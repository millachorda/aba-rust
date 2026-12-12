//! How Windows keeps ABA's data to itself: DPAPI for the secrets, access
//! control lists on the data folder, and a named mutex for the state lock
//! (Go: `protect_windows.go`).

use std::sync::{Mutex, MutexGuard};

use anyhow::{anyhow, bail};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree, WAIT_ABANDONED, WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetNamedSecurityInfoW,
};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPT_STRING, CRYPT_STRING_BASE64, CRYPT_STRING_NOCRLF,
    CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptBinaryToStringA, CryptProtectData,
    CryptStringToBinaryA, CryptUnprotectData,
};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
};
use windows::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};
use windows::core::{BOOL, HSTRING, PCWSTR, PSTR};

/// A security descriptor made from SDDL, freed on drop.
struct Sd(PSECURITY_DESCRIPTOR);

impl Sd {
    fn from_sddl(sddl: &str) -> anyhow::Result<Sd> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: sd receives a LocalAlloc'd descriptor that Drop frees.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(sddl),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )?
        };
        Ok(Sd(sd))
    }
}

impl Drop for Sd {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}

/// restrictSecrets leaves the secrets file to SYSTEM + Administrators only, no
/// inheritance from the data dir.
pub(super) fn restrict_secrets(path: &str) -> anyhow::Result<()> {
    set_sddl(path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)")
}

/// SetSDDL applies a protected DACL from SDDL to a file or directory.
pub fn set_sddl(path: &str, sddl: &str) -> anyhow::Result<()> {
    let sd = Sd::from_sddl(sddl)?;
    let mut present = BOOL::default();
    let mut defaulted = BOOL::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: sd is a valid descriptor; dacl points inside it and sd outlives its use.
    unsafe { GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted)? };
    // SAFETY: dacl is valid (or null) for the duration of the call.
    let r = unsafe {
        SetNamedSecurityInfoW(
            &HSTRING::from(path),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl),
            None,
        )
    };
    if r != ERROR_SUCCESS {
        return Err(windows::core::Error::from(r).into());
    }
    Ok(())
}

/// Copies a DPAPI output blob and frees it.
fn take_blob(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    // SAFETY: DPAPI returned cbData bytes at pbData, LocalAlloc'd.
    unsafe {
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(Some(HLOCAL(out.pbData as *mut _)));
        v
    }
}

pub(super) fn protect(b: &[u8]) -> anyhow::Result<Vec<u8>> {
    let b = if b.is_empty() { b"{}".as_slice() } else { b };
    let input = CRYPT_INTEGER_BLOB {
        cbData: b.len() as u32,
        pbData: b.as_ptr() as *mut u8,
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: input borrows b for the call; out is freed by take_blob.
    unsafe {
        CryptProtectData(
            &input,
            PCWSTR::null(),
            None,
            None,
            None,
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )?
    };
    Ok(take_blob(out))
}

pub(super) fn unprotect(b: &[u8]) -> anyhow::Result<Vec<u8>> {
    if b.is_empty() {
        return Ok(b"{}".to_vec());
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: b.len() as u32,
        pbData: b.as_ptr() as *mut u8,
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: input borrows b for the call; out is freed by take_blob.
    unsafe {
        CryptUnprotectData(
            &input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )?
    };
    Ok(take_blob(out))
}

/// Standard base64 with padding, one line (Go's `base64.StdEncoding`).
pub(super) fn base64_encode(b: &[u8]) -> anyhow::Result<String> {
    if b.is_empty() {
        return Ok(String::new());
    }
    let flags = CRYPT_STRING(CRYPT_STRING_BASE64.0 | CRYPT_STRING_NOCRLF);
    let mut n = 0u32;
    // SAFETY: size query, then a buffer of the size Windows asked for.
    unsafe {
        CryptBinaryToStringA(b, flags, None, &mut n).ok()?;
        let mut buf = vec![0u8; n as usize];
        CryptBinaryToStringA(b, flags, Some(PSTR(buf.as_mut_ptr())), &mut n).ok()?;
        buf.truncate(n as usize);
        Ok(String::from_utf8(buf)?)
    }
}

pub(super) fn base64_decode(s: &str) -> anyhow::Result<Vec<u8>> {
    if s.is_empty() {
        return Ok(Vec::new());
    }
    let mut n = 0u32;
    // SAFETY: size query, then a buffer of the size Windows asked for.
    unsafe {
        CryptStringToBinaryA(s.as_bytes(), CRYPT_STRING_BASE64, None, &mut n, None, None)
            .map_err(|e| anyhow!("illegal base64 data: {e}"))?;
        let mut buf = vec![0u8; n as usize];
        CryptStringToBinaryA(
            s.as_bytes(),
            CRYPT_STRING_BASE64,
            Some(buf.as_mut_ptr()),
            &mut n,
            None,
            None,
        )?;
        buf.truncate(n as usize);
        Ok(buf)
    }
}

/// SYSTEM + Administrators: full. Nobody else, not even to read.
const PRIVATE_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// The public folder: Users may read.
const PUBLIC_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

/// lockDir makes dir (and everything already in it) private, except for its
/// public subfolder.
pub(super) fn lock_dir(dir: &str, public: &str) -> anyhow::Result<()> {
    for d in [dir, public] {
        std::fs::create_dir_all(d)?;
    }
    set_sddl(dir, PRIVATE_SDDL)?;
    set_sddl(public, PUBLIC_SDDL)
}

/// STATE_LOCK_NAME is a machine-wide mutex shared by the service and the CLI.
const STATE_LOCK_NAME: &str = r"Global\ABAStateLock";

/// Serialises threads within one process. Needed because a Windows mutex is
/// re-entrant per thread, so a second take on the same thread would "succeed".
static IN_PROCESS: Mutex<()> = Mutex::new(());

/// Held state lock; released on drop. Not `Send`: a Windows mutex must be
/// released by the thread that took it.
pub(super) struct StateLock {
    h: HANDLE,
    _in_process: MutexGuard<'static, ()>,
}

impl Drop for StateLock {
    fn drop(&mut self) {
        // SAFETY: h is our owned, acquired mutex handle; this is the owning thread.
        unsafe {
            let _ = ReleaseMutex(self.h);
            let _ = CloseHandle(self.h);
        }
    }
}

pub(super) fn lock_state() -> anyhow::Result<StateLock> {
    lock_state_named(STATE_LOCK_NAME)
}

fn lock_state_named(name: &str) -> anyhow::Result<StateLock> {
    let guard = IN_PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    // Explicit DACL: whichever of SYSTEM (service) or an elevated admin (CLI)
    // creates the mutex first, the other must be able to open it.
    let sd = Sd::from_sddl("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)")?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0.0,
        bInheritHandle: false.into(),
    };
    // SAFETY: sa and its descriptor live through the call.
    let h = unsafe { CreateMutexW(Some(&sa), false, &HSTRING::from(name)) }
        .map_err(|e| anyhow!("state lock: {e}"))?;
    // SAFETY: h is a valid mutex handle.
    let ev = unsafe { WaitForSingleObject(h, 30_000) };
    if ev != WAIT_OBJECT_0 && ev != WAIT_ABANDONED {
        // SAFETY: h is ours.
        unsafe {
            let _ = CloseHandle(h);
        }
        bail!("state lock: timed out");
    }
    Ok(StateLock {
        h,
        _in_process: guard,
    })
}

/// readableByAll opens the published status file to everyone. The public
/// folder's permissions are inherited by what's written into it.
pub(super) fn readable_by_all(_path: &str) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::time::{Duration, Instant};

    /// Many threads taking the state lock at once: it must be exclusive, and
    /// never get stuck.
    #[test]
    fn state_lock_is_exclusive_across_threads() {
        let name = format!(
            r"Local\ABATestLock-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        static INSIDE: AtomicI32 = AtomicI32::new(0);
        static MAX_INSIDE: AtomicI32 = AtomicI32::new(0);
        let start = Instant::now();
        std::thread::scope(|s| {
            for _ in 0..16 {
                s.spawn(|| {
                    for _ in 0..25 {
                        let lock = lock_state_named(&name).expect("lock");
                        let n = INSIDE.fetch_add(1, Ordering::SeqCst) + 1;
                        MAX_INSIDE.fetch_max(n, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(1));
                        INSIDE.fetch_sub(1, Ordering::SeqCst);
                        drop(lock);
                    }
                });
            }
        });
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "lock was too slow (stuck?)"
        );
        let m = MAX_INSIDE.load(Ordering::SeqCst);
        assert_eq!(m, 1, "{m} threads held the lock at once");
    }

    #[test]
    fn base64_matches_std_encoding() {
        assert_eq!(
            base64_encode(b"hello world!?").unwrap(),
            "aGVsbG8gd29ybGQhPw=="
        );
        assert_eq!(
            base64_decode("aGVsbG8gd29ybGQhPw==").unwrap(),
            b"hello world!?"
        );
        let long = vec![0xffu8; 200];
        let enc = base64_encode(&long).unwrap();
        assert!(!enc.contains(['\r', '\n']));
        assert_eq!(base64_decode(&enc).unwrap(), long);
    }

    /// The data folder's permissions, on a temp folder: after locking, a
    /// program without admin rights can't read what's in it (including files
    /// that were there before), but can read the public corner.
    #[test]
    fn locked_folder_is_unreadable_without_admin() {
        if crate::winsec::is_elevated() {
            eprintln!("skipped: this test is about what a non-admin program can read");
            return;
        }
        let root = crate::config::test_dir("lock");
        let dir = root.join("FileAccessMonitor");
        let public = dir.join("public");
        std::fs::create_dir_all(dir.join("alerts")).unwrap();
        let state = dir.join("state.json");
        let alert = dir.join("alerts").join("a.json");
        std::fs::write(&state, r#"{"baits":{}}"#).unwrap(); // there before the lock, like on an upgrade
        std::fs::write(&alert, "{}").unwrap();
        let (ds, ps) = (dir.to_str().unwrap(), public.to_str().unwrap());

        // Whatever happens, hand the folder back so the test can clean up.
        struct Restore<'a>(&'a str, &'a std::path::Path);
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                let _ = set_sddl(
                    self.0,
                    "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)",
                );
                let _ = std::fs::remove_dir_all(self.1);
            }
        }
        let _restore = Restore(ds, &root);

        lock_dir(ds, ps).unwrap();
        for p in [&state, &alert] {
            let e = std::fs::read(p).unwrap_err();
            assert_eq!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied,
                "{} is still readable without admin rights",
                p.display()
            );
        }
        let e = std::fs::read_dir(&dir).unwrap_err();
        assert_eq!(
            e.kind(),
            std::io::ErrorKind::PermissionDenied,
            "the folder can still be listed"
        );
        std::fs::read_dir(&public).expect("the public corner should be readable");
        let e = std::fs::read(dir.join("does-not-exist.json")).unwrap_err();
        assert_eq!(
            e.kind(),
            std::io::ErrorKind::NotFound,
            "a missing file should read as missing, so `aba` can tell \"not installed\""
        );
    }
}
