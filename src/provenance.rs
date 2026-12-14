//! "Who made this program, and does the operating system vouch for that?"
//! (Go: `internal/provenance`). The severity and trust logic is built on the
//! answer: stealers are almost always programs nobody vouches for.
//!
//! On Windows, who made a program is its Authenticode signature: embedded in
//! the file, or (how most of Windows itself is signed) listed in a system
//! catalog. Signer is the certificate's display name.
//!
//! Go's `provenance.Result` is `Provenance` here (`Result` clashes with Rust's).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, INVALID_HANDLE_VALUE};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::Cryptography::{CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_DATA_UNION_CHOICE, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
    WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvCertFromChain,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrustEx,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows::core::{HSTRING, PCWSTR};

/// Result of checking a program file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// Claims a maker at all (has a signature).
    #[serde(rename = "signed")]
    pub signed: bool,
    /// And the operating system vouches for it (chain + hash verified).
    #[serde(rename = "valid")]
    pub valid: bool,
    /// Who: the publisher's display name.
    #[serde(rename = "signer", default, skip_serializing_if = "String::is_empty")]
    pub signer: String,
    /// Signed through a system catalog, not in the file.
    #[serde(
        rename = "catalog",
        default,
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub catalog: bool,
    #[serde(rename = "error", default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// Why the signature wasn't checked (Go puts `id` and `unknown` before it).
    #[serde(
        rename = "unchecked",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub unchecked: String,
}

/// How a Provenance reads in an alert.
impl fmt::Display for Provenance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.valid {
            write!(f, "signed by {}", self.signer)?;
            if self.catalog {
                write!(f, " (catalog)")?;
            }
            Ok(())
        } else if self.signed {
            write!(f, "INVALID signature ({})", self.error)
        } else {
            write!(f, "unsigned")
        }
    }
}

const TRUST_E_NOSIGNATURE: u32 = 0x800B0100;
const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B0003;
const TRUST_E_PROVIDER_UNKNOWN: u32 = 0x800B0001;

/// How long a result is reused. Short on purpose: see file_key.
const CACHE_FOR: Duration = Duration::from_secs(2 * 60);

static CACHE: Mutex<Option<HashMap<String, (Provenance, Instant)>>> = Mutex::new(None);

/// Identifies the file at path as it is right now: its path plus its identity
/// on disk, size and modification time. A result cached under the path alone
/// would let a signed file be verified, then swapped for another one at the
/// same path that inherits the "signed" verdict. (Size and time can be forged
/// by overwriting in place, which is why results also expire soon.)
fn file_key(path: &str) -> String {
    let key = path.to_lowercase();
    let Some(fi) = crate::paths::file_info(path) else {
        return key;
    };
    let mut b = Vec::with_capacity(25);
    b.extend_from_slice(&fi.dwVolumeSerialNumber.to_le_bytes());
    b.extend_from_slice(&fi.nFileIndexLow.to_le_bytes());
    b.extend_from_slice(&fi.nFileIndexHigh.to_le_bytes());
    b.extend_from_slice(&fi.nFileSizeLow.to_le_bytes());
    b.push(fi.nFileSizeHigh as u8);
    b.extend_from_slice(&fi.ftLastWriteTime.dwLowDateTime.to_le_bytes());
    b.extend_from_slice(&fi.ftLastWriteTime.dwHighDateTime.to_le_bytes());
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{key}|{hex}")
}

/// Checks path, trying the embedded signature first and then the system
/// catalogs. Results are cached briefly per file (see file_key).
pub fn verify(path: &str) -> Provenance {
    let key = file_key(path);
    {
        let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        let cache = g.get_or_insert_with(HashMap::new);
        cache.retain(|_, (_, at)| at.elapsed() <= CACHE_FOR);
        if let Some((r, _)) = cache.get(&key) {
            return r.clone();
        }
    }
    let mut res = verify_embedded(path);
    if !res.signed
        && let Some(cr) = verify_catalog(path)
    {
        res = cr;
    }
    let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    g.get_or_insert_with(HashMap::new)
        .insert(key, (res.clone(), Instant::now()));
    res
}

fn verify_embedded(path: &str) -> Provenance {
    let p = HSTRING::from(path);
    let mut fi = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(p.as_ptr()),
        ..Default::default()
    };
    run_win_trust(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut fi }, false)
}

fn run_win_trust(
    choice: WINTRUST_DATA_UNION_CHOICE,
    info: WINTRUST_DATA_0,
    catalog: bool,
) -> Provenance {
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE, // offline-safe; we may be isolated
        dwUnionChoice: choice,
        Anonymous: info,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let hwnd = HWND(INVALID_HANDLE_VALUE.0);
    // SAFETY: data and the union member it points at outlive both calls.
    let code = unsafe { WinVerifyTrustEx(hwnd, &mut action, &mut data) } as u32;
    let mut res = Provenance {
        catalog,
        ..Default::default()
    };
    match code {
        0 => {
            res.signed = true;
            res.valid = true;
        }
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {}
        c => {
            res.signed = true;
            res.error = windows::core::Error::from_hresult(windows::core::HRESULT(c as i32))
                .message()
                .trim_end()
                .to_string();
        }
    }
    if res.signed && !data.hWVTStateData.is_invalid() && !data.hWVTStateData.0.is_null() {
        res.signer = signer_name(data.hWVTStateData);
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: closes the state opened above.
    unsafe { WinVerifyTrustEx(hwnd, &mut action, &mut data) };
    res
}

fn signer_name(state: HANDLE) -> String {
    // SAFETY: all pointers come from WinTrust and stay valid until the state is closed.
    unsafe {
        let prov = WTHelperProvDataFromStateData(state);
        if prov.is_null() {
            return String::new();
        }
        let sgnr = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
        if sgnr.is_null() {
            return String::new();
        }
        let pc = WTHelperGetProvCertFromChain(sgnr, 0);
        if pc.is_null() || (*pc).pCert.is_null() {
            return String::new();
        }
        let mut buf = [0u16; 256];
        let n = CertGetNameStringW(
            (*pc).pCert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            None,
            Some(&mut buf),
        );
        if n <= 1 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..(n as usize - 1)])
    }
}

/// Looks the file's hash up in the system catalogs (how most in-box Windows
/// binaries are signed). None if no catalog contains it.
fn verify_catalog(path: &str) -> Option<Provenance> {
    let hpath = HSTRING::from(path);
    // SAFETY: plain Win32 calls; every handle is released on every path.
    unsafe {
        let f = CreateFileW(
            &hpath,
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        .ok()?;
        let mut out = None;
        for alg in ["SHA256", "SHA1"] {
            let mut admin: isize = 0;
            if CryptCATAdminAcquireContext2(&mut admin, None, &HSTRING::from(alg), None, None)
                .is_err()
            {
                continue;
            }
            let r = catalog_lookup(admin, f, &hpath);
            let _ = CryptCATAdminReleaseContext(admin, 0);
            if let Some(r) = r {
                out = Some(r);
                break;
            }
        }
        let _ = CloseHandle(f);
        out
    }
}

unsafe fn catalog_lookup(admin: isize, f: HANDLE, path: &HSTRING) -> Option<Provenance> {
    unsafe {
        let mut size: u32 = 64;
        let mut hash = vec![0u8; size as usize];
        CryptCATAdminCalcHashFromFileHandle2(admin, f, &mut size, Some(hash.as_mut_ptr()), None)
            .ok()?;
        hash.truncate(size as usize);
        let cat = CryptCATAdminEnumCatalogFromHash(admin, &hash, None, None);
        if cat == 0 {
            return None;
        }
        let mut ci = CATALOG_INFO {
            cbStruct: size_of::<CATALOG_INFO>() as u32,
            ..Default::default()
        };
        let res = if CryptCATCatalogInfoFromContext(cat, &mut ci, 0).is_ok() {
            let tag: String = hash.iter().map(|x| format!("{x:02X}")).collect();
            let tag = HSTRING::from(tag);
            let mut wci = WINTRUST_CATALOG_INFO {
                cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                pcwszCatalogFilePath: PCWSTR(ci.wszCatalogFile.as_ptr()),
                pcwszMemberTag: PCWSTR(tag.as_ptr()),
                pcwszMemberFilePath: PCWSTR(path.as_ptr()),
                hMemberFile: f,
                pbCalculatedFileHash: hash.as_mut_ptr(),
                cbCalculatedFileHash: size,
                hCatAdmin: admin,
                ..Default::default()
            };
            let r = run_win_trust(
                WTD_CHOICE_CATALOG,
                WINTRUST_DATA_0 { pCatalog: &mut wci },
                true,
            );
            r.signed.then_some(r)
        } else {
            None
        };
        let _ = CryptCATAdminReleaseCatalogContext(admin, cat, 0);
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn cmd_exe() -> String {
        format!(
            r"{}\System32\cmd.exe",
            std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())
        )
    }

    fn tmpdir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("aba-prov-{name}-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn catalog_signed_system_binary() {
        let r = verify(&cmd_exe());
        assert!(r.valid && r.signer.contains("Microsoft"), "cmd.exe: {r:?}");
    }

    #[test]
    fn unsigned_test_binary() {
        let exe = std::env::current_exe().unwrap(); // cargo test binaries are unsigned
        let r = verify(exe.to_str().unwrap());
        assert!(!r.signed && !r.valid, "test binary: {r:?}");
    }

    #[test]
    fn tampered_copy_is_not_valid() {
        let Ok(mut b) = fs::read(cmd_exe()) else {
            return;
        };
        let dir = tmpdir("tamper");
        // A renamed copy outside System32 is still catalog-valid (same hash)…
        let cp = dir.join("MsMpEng.exe");
        fs::write(&cp, &b).unwrap();
        let r = verify(cp.to_str().unwrap());
        assert!(r.valid, "identical copy should still verify: {r:?}");
        // …but one flipped byte must not be.
        let mid = b.len() / 2;
        b[mid] ^= 0xff;
        let bad = dir.join("evil.exe");
        fs::write(&bad, &b).unwrap();
        let r = verify(bad.to_str().unwrap());
        assert!(!r.valid, "tampered copy verified: {r:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    // A signed file is verified, then swapped for something else at the same
    // path. The earlier "signed" result must not carry over to the new file.
    #[test]
    fn result_is_not_reused_for_a_different_file_at_the_same_path() {
        let Ok(signed) = fs::read(cmd_exe()) else {
            return;
        };
        let unsigned = fs::read(std::env::current_exe().unwrap()).unwrap();
        let dir = tmpdir("swap");
        let p = dir.join("tool.exe");
        let ps = p.to_str().unwrap();
        fs::write(&p, &signed).unwrap();
        assert!(verify(ps).valid, "signed copy");
        // Replaced by a different file (a new file under the old name)...
        fs::remove_file(&p).unwrap();
        fs::write(&p, &unsigned).unwrap();
        assert!(
            !verify(ps).valid,
            "an unsigned file inherited the signature of the file it replaced"
        );
        // ...and overwritten in place.
        fs::write(&p, &signed).unwrap();
        assert!(verify(ps).valid, "signed again");
        fs::write(&p, &unsigned).unwrap(); // truncates in place, same file ID
        assert!(
            !verify(ps).valid,
            "a file overwritten in place kept its old signature result"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn display() {
        let r = Provenance {
            signed: true,
            valid: true,
            signer: "Microsoft Windows".into(),
            catalog: true,
            ..Default::default()
        };
        assert_eq!(r.to_string(), "signed by Microsoft Windows (catalog)");
        assert_eq!(Provenance::default().to_string(), "unsigned");
        assert_eq!(
            serde_json::to_string(&Provenance::default()).unwrap(),
            r#"{"signed":false,"valid":false}"#
        );
    }
}
