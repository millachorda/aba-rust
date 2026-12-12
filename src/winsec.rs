//! The Windows security plumbing ABA relies on (Go: `internal/winsec`):
//! privileges, elevation, file audit rules (SACLs) and the system audit policy.

use anyhow::{Context, anyhow, bail};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_NOT_ALL_ASSIGNED, ERROR_SUCCESS, GetLastError, HANDLE, HLOCAL, LUID,
    LocalFree,
};
use windows::Win32::Security::Authentication::Identity::{
    AUDIT_POLICY_INFORMATION, AuditFree, AuditQuerySystemPolicy, AuditSetSystemPolicy,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, EXPLICIT_ACCESS_W, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    SET_AUDIT_SUCCESS, SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID,
    TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows::Win32::Security::{
    ACE_FLAGS, ACL, AdjustTokenPrivileges, CreateWellKnownSid, DeleteAce, EqualSid, GetAce,
    GetTokenInformation, INHERIT_ONLY_ACE, INHERITED_ACE, LUID_AND_ATTRIBUTES, LookupAccountSidW,
    LookupPrivilegeValueW, NO_INHERITANCE, NO_PROPAGATE_INHERIT_ACE, OBJECT_INHERIT_ACE,
    PROTECTED_SACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SACL_SECURITY_INFORMATION,
    SE_PRIVILEGE_ENABLED, SID_NAME_USE, SYSTEM_AUDIT_ACE, TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION,
    TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
    UNPROTECTED_SACL_SECURITY_INFORMATION, WinWorldSid,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{GUID, HSTRING, PCWSTR, PWSTR};

pub const SE_SECURITY_PRIVILEGE: &str = "SeSecurityPrivilege";
pub const SE_DEBUG_PRIVILEGE: &str = "SeDebugPrivilege";

const FILE_READ_DATA: u32 = 0x0001;
const FILE_WRITE_DATA: u32 = 0x0002;
const FILE_APPEND_DATA: u32 = 0x0004;
const FILE_EXECUTE: u32 = 0x0020;
const ACCESS_DELETE: u32 = 0x0001_0000;

/// What we audit on baits: reading content, changing it, and deletion/rename.
/// "Execute" counts as reading: a file opened for execute only can be mapped
/// into memory and read there without ever asking for read access, which an
/// audit rule on ReadData alone never sees. Writing and appending are what
/// ransomware and wipers do to a file, with or without reading it first.
pub const BAIT_AUDIT_MASK: u32 =
    FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_EXECUTE | ACCESS_DELETE;

/// Interprets 4663 access masks.
pub fn access_mask_is_read(mask: u32) -> bool {
    mask & (FILE_READ_DATA | FILE_EXECUTE) != 0
}
pub fn access_mask_is_write(mask: u32) -> bool {
    mask & (FILE_WRITE_DATA | FILE_APPEND_DATA) != 0
}
pub fn access_mask_is_delete(mask: u32) -> bool {
    mask & ACCESS_DELETE != 0
}

struct Token(HANDLE);
impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: we own the handle.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

fn process_token(
    access: windows::Win32::Security::TOKEN_ACCESS_MASK,
) -> windows::core::Result<Token> {
    let mut h = HANDLE::default();
    // SAFETY: plain Win32 call.
    unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut h)? };
    Ok(Token(h))
}

/// Whether the current process runs with an elevated admin token.
pub fn is_elevated() -> bool {
    let Ok(tok) = process_token(TOKEN_QUERY) else {
        return false;
    };
    let mut e = TOKEN_ELEVATION::default();
    let mut n = 0u32;
    // SAFETY: e is the right size for TokenElevation.
    unsafe {
        GetTokenInformation(
            tok.0,
            TokenElevation,
            Some(&mut e as *mut _ as *mut _),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut n,
        )
    }
    .is_ok()
        && e.TokenIsElevated != 0
}

/// Turns on a privilege in the current process token.
pub fn enable_privilege(name: &str) -> anyhow::Result<()> {
    let tok = process_token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)?;
    let mut luid = LUID::default();
    // SAFETY: plain Win32 calls with valid pointers.
    unsafe {
        LookupPrivilegeValueW(PCWSTR::null(), &HSTRING::from(name), &mut luid)?;
        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        AdjustTokenPrivileges(tok.0, false, Some(&tp), 0, None, None)
            .context("AdjustTokenPrivileges")?;
        // The API "succeeds" with ERROR_NOT_ALL_ASSIGNED when we don't hold the privilege.
        if GetLastError() == ERROR_NOT_ALL_ASSIGNED {
            bail!("privilege {name} not held (run as administrator)");
        }
    }
    Ok(())
}

/// A SID in a buffer we own.
struct Sid(Vec<u8>);
impl Sid {
    fn psid(&self) -> PSID {
        PSID(self.0.as_ptr() as *mut _)
    }
}

fn everyone() -> windows::core::Result<Sid> {
    let mut n = 68u32; // SECURITY_MAX_SID_SIZE
    let mut buf = vec![0u8; n as usize];
    // SAFETY: buf has n bytes.
    unsafe {
        CreateWellKnownSid(
            WinWorldSid,
            None,
            Some(PSID(buf.as_mut_ptr() as *mut _)),
            &mut n,
        )?
    };
    buf.truncate(n as usize);
    Ok(Sid(buf))
}

/// An ACL in an 8-aligned buffer we own (or one LocalAlloc'd by Windows).
pub enum Acl {
    Owned(Vec<u64>),
    Local(*mut ACL),
}

impl Acl {
    pub fn as_ptr(&self) -> *const ACL {
        match self {
            Acl::Owned(b) => b.as_ptr() as *const ACL,
            Acl::Local(p) => *p,
        }
    }
    #[cfg(test)]
    fn header(&self) -> &ACL {
        // SAFETY: both variants point at a valid ACL header.
        unsafe { &*self.as_ptr() }
    }
}

impl Drop for Acl {
    fn drop(&mut self) {
        if let Acl::Local(p) = self {
            // SAFETY: allocated by SetEntriesInAcl with LocalAlloc.
            unsafe { LocalFree(Some(HLOCAL(*p as *mut _))) };
        }
    }
}

/// A valid ACL with no entries.
pub fn empty_acl() -> Acl {
    let mut b = vec![0u64; 1]; // 8 bytes, 8-aligned
    // SAFETY: the buffer holds exactly one 8-byte ACL header.
    let a = unsafe { &mut *(b.as_mut_ptr() as *mut ACL) };
    a.AclRevision = 2; // ACL_REVISION
    a.AclSize = 8;
    Acl::Owned(b)
}

fn audit_acl(mask: u32, inheritance: ACE_FLAGS, old: Option<*const ACL>) -> anyhow::Result<Acl> {
    let everyone = everyone()?;
    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: mask,
        grfAccessMode: SET_AUDIT_SUCCESS,
        grfInheritance: inheritance,
        Trustee: TRUSTEE_W {
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstrName: PWSTR(everyone.0.as_ptr() as *mut _),
            ..Default::default()
        },
    };
    let mut out: *mut ACL = std::ptr::null_mut();
    // SAFETY: ea and everyone live through the call; out is LocalAlloc'd.
    let r = unsafe { SetEntriesInAclW(Some(&[ea]), old, &mut out) };
    if r != ERROR_SUCCESS {
        return Err(windows::core::Error::from(r).into());
    }
    Ok(Acl::Local(out))
}

fn set_sacl(
    path: &str,
    info: windows::Win32::Security::OBJECT_SECURITY_INFORMATION,
    acl: &Acl,
) -> anyhow::Result<()> {
    // SAFETY: acl is a valid ACL for the duration of the call.
    let r = unsafe {
        SetNamedSecurityInfoW(
            &HSTRING::from(path),
            SE_FILE_OBJECT,
            info,
            None,
            None,
            None,
            Some(acl.as_ptr()),
        )
    };
    if r != ERROR_SUCCESS {
        return Err(windows::core::Error::from(r).into());
    }
    Ok(())
}

/// Replaces the file's SACL with "audit successful ReadData, WriteData,
/// AppendData, Execute and DELETE by Everyone". Requires SeSecurityPrivilege
/// (admin). Malware running as the user can neither see nor remove this rule.
pub fn set_bait_audit(path: &str) -> anyhow::Result<()> {
    enable_privilege(SE_SECURITY_PRIVILEGE)?;
    let acl = audit_acl(BAIT_AUDIT_MASK, NO_INHERITANCE, None)?;
    set_sacl(
        path,
        SACL_SECURITY_INFORMATION | PROTECTED_SACL_SECURITY_INFORMATION,
        &acl,
    )
}

/// Removes all audit entries from the file's SACL.
pub fn clear_audit(path: &str) -> anyhow::Result<()> {
    enable_privilege(SE_SECURITY_PRIVILEGE)?;
    set_sacl(
        path,
        SACL_SECURITY_INFORMATION | UNPROTECTED_SACL_SECURITY_INFORMATION,
        &empty_acl(),
    )
}

/// A security descriptor Windows allocated, and the SACL inside it.
struct Sd {
    sd: PSECURITY_DESCRIPTOR,
    sacl: *mut ACL,
}
impl Drop for Sd {
    fn drop(&mut self) {
        if !self.sd.0.is_null() {
            // SAFETY: allocated by GetNamedSecurityInfo.
            unsafe { LocalFree(Some(HLOCAL(self.sd.0))) };
        }
    }
}

fn get_sacl(path: &str) -> anyhow::Result<Sd> {
    enable_privilege(SE_SECURITY_PRIVILEGE)?;
    let mut sd = Sd {
        sd: PSECURITY_DESCRIPTOR::default(),
        sacl: std::ptr::null_mut(),
    };
    // SAFETY: out-pointers are valid; sd frees the descriptor.
    let r = unsafe {
        GetNamedSecurityInfoW(
            &HSTRING::from(path),
            SE_FILE_OBJECT,
            SACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            Some(&mut sd.sacl),
            &mut sd.sd,
        )
    };
    if r != ERROR_SUCCESS {
        return Err(windows::core::Error::from(r).into());
    }
    Ok(sd)
}

/// The audit ACEs of acl, with their index.
fn audit_aces(acl: *const ACL) -> Vec<(u32, *const SYSTEM_AUDIT_ACE)> {
    if acl.is_null() {
        return Vec::new();
    }
    // SAFETY: acl is a valid ACL; GetAce bounds-checks the index.
    let n = unsafe { (*acl).AceCount } as u32;
    let mut out = Vec::new();
    for i in 0..n {
        let mut ace: *mut std::ffi::c_void = std::ptr::null_mut();
        if unsafe { GetAce(acl, i, &mut ace) }.is_err() {
            continue;
        }
        out.push((i, ace as *const SYSTEM_AUDIT_ACE));
    }
    out
}

const SYSTEM_AUDIT_ACE_TYPE: u8 = 2;
const SUCCESSFUL_ACCESS_ACE_FLAG: u8 = 0x40;

/// Whether the file's SACL still audits everything in BAIT_AUDIT_MASK (a rule
/// from an older version, without Execute, doesn't count: the health check
/// then re-applies it).
pub fn has_bait_audit(path: &str) -> anyhow::Result<bool> {
    let sd = get_sacl(path)?;
    Ok(audit_aces(sd.sacl).into_iter().any(|(_, ace)| {
        // SAFETY: GetAce returned a valid ACE inside the SACL.
        let ace = unsafe { &*ace };
        ace.Header.AceType == SYSTEM_AUDIT_ACE_TYPE && ace.Mask & BAIT_AUDIT_MASK == BAIT_AUDIT_MASK
    }))
}

// ---- System audit policy ("Audit File System" subcategory) ----

/// The locale-independent "File System" subcategory.
pub const FILE_SYSTEM_AUDIT_GUID: GUID = GUID::from_values(
    0x0CCE921D,
    0x69AE,
    0x11D9,
    [0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30],
);

pub const AUDIT_SUCCESS: u32 = 0x1;
pub const AUDIT_FAILURE: u32 = 0x2;
const AUDIT_NONE: u32 = 0x4;

/// The current flags (AUDIT_SUCCESS|AUDIT_FAILURE).
pub fn file_system_audit() -> anyhow::Result<u32> {
    enable_privilege(SE_SECURITY_PRIVILEGE)?;
    let mut out: *mut AUDIT_POLICY_INFORMATION = std::ptr::null_mut();
    // SAFETY: out receives one AUDIT_POLICY_INFORMATION, freed with AuditFree.
    unsafe {
        if AuditQuerySystemPolicy(&[FILE_SYSTEM_AUDIT_GUID], &mut out) == 0 || out.is_null() {
            return Err(anyhow!(windows::core::Error::from_thread()))
                .context("AuditQuerySystemPolicy");
        }
        let info = (*out).AuditingInformation;
        AuditFree(out as *const _);
        Ok(info & (AUDIT_SUCCESS | AUDIT_FAILURE))
    }
}

/// Sets the "File System" subcategory flags exactly.
pub fn set_file_system_audit(flags: u32) -> anyhow::Result<()> {
    enable_privilege(SE_SECURITY_PRIVILEGE)?;
    let mut info = flags & (AUDIT_SUCCESS | AUDIT_FAILURE);
    if info == 0 {
        info = AUDIT_NONE;
    }
    let p = AUDIT_POLICY_INFORMATION {
        AuditSubCategoryGuid: FILE_SYSTEM_AUDIT_GUID,
        AuditingInformation: info,
        AuditCategoryGuid: GUID::zeroed(),
    };
    // SAFETY: plain call with a one-element slice.
    if unsafe { AuditSetSystemPolicy(&[p]) } == 0 {
        return Err(anyhow!(windows::core::Error::from_thread())).context("AuditSetSystemPolicy");
    }
    Ok(())
}

/// Turns on success auditing, preserving failure auditing. Returns whether it
/// had to change anything.
pub fn ensure_file_system_audit() -> anyhow::Result<bool> {
    let cur = file_system_audit()?;
    if cur & AUDIT_SUCCESS != 0 {
        return Ok(false);
    }
    set_file_system_audit(cur | AUDIT_SUCCESS)?;
    Ok(true)
}

/// The SID string and `DOMAIN\account` name of the current process user.
pub fn current_user_sid() -> anyhow::Result<(String, String)> {
    let tok = process_token(TOKEN_QUERY)?;
    let mut n = 0u32;
    // SAFETY: first call sizes the buffer, second fills it.
    unsafe {
        let _ = GetTokenInformation(tok.0, TokenUser, None, 0, &mut n);
        let mut buf = vec![0u64; (n as usize).div_ceil(8)];
        GetTokenInformation(
            tok.0,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut _),
            n,
            &mut n,
        )?;
        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        let sid = sid_string(tu.User.Sid)?;
        let name = match lookup_account(tu.User.Sid) {
            Some((account, domain)) if !domain.is_empty() => format!("{domain}\\{account}"),
            Some((account, _)) => account,
            None => String::new(),
        };
        Ok((sid, name))
    }
}

/// `S-1-5-...` form of a SID.
pub fn sid_string(sid: PSID) -> windows::core::Result<String> {
    let mut s = PWSTR::null();
    // SAFETY: s is LocalAlloc'd by Windows and freed here.
    unsafe {
        ConvertSidToStringSidW(sid, &mut s)?;
        let out = s.to_string().unwrap_or_default();
        LocalFree(Some(HLOCAL(s.0 as *mut _)));
        Ok(out)
    }
}

/// (account, domain) of a SID.
pub fn lookup_account(sid: PSID) -> Option<(String, String)> {
    let (mut n, mut d) = (256u32, 256u32);
    let mut name = vec![0u16; n as usize];
    let mut dom = vec![0u16; d as usize];
    let mut used = SID_NAME_USE::default();
    // SAFETY: buffers are sized by n and d.
    unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid,
            Some(PWSTR(name.as_mut_ptr())),
            &mut n,
            Some(PWSTR(dom.as_mut_ptr())),
            &mut d,
            &mut used,
        )
        .ok()?;
    }
    Some((
        String::from_utf16_lossy(&name[..n as usize]),
        String::from_utf16_lossy(&dom[..d as usize]),
    ))
}

// ---- The flight recorder's audit rules (see module recorder) ----
//
// On the folders that hold your real browser profiles, wallets and keys, an
// audit rule that every file directly in the folder inherits. A rule on each
// file would be lost whenever an app replaces the file with a new one; an
// inherited one is on every new file from the moment it's made.
//
// It's kept as small as it can be:
//
//   - Only "read data", only successes: a program changing or listing a
//     file isn't logged.
//   - Only the files directly in that folder (NO_PROPAGATE): never the cache
//     folders below a profile, where a browser works all day.
//   - Never the folder itself (INHERIT_ONLY), never other rules: it's added
//     to whatever audit rules the folder has, and removing it takes only it.
//
// It's recognised as ABA's by its exact shape (that mask, those flags,
// Everyone), so uninstalling removes exactly what ABA added.

/// What the recorder audits: reading a file's data.
pub const RECORDER_AUDIT_MASK: u32 = FILE_READ_DATA;

const RECORDER_INHERIT: ACE_FLAGS =
    ACE_FLAGS(OBJECT_INHERIT_ACE.0 | NO_PROPAGATE_INHERIT_ACE.0 | INHERIT_ONLY_ACE.0);

/// Indexes of ABA's recorder rules in acl.
fn recorder_aces(acl: *const ACL) -> Vec<u32> {
    let Ok(everyone) = everyone() else {
        return Vec::new();
    };
    let want = RECORDER_INHERIT.0 as u8;
    audit_aces(acl)
        .into_iter()
        .filter(|&(_, ace)| {
            // SAFETY: GetAce returned a valid ACE inside the SACL.
            let a = unsafe { &*ace };
            let flags = a.Header.AceFlags;
            a.Header.AceType == SYSTEM_AUDIT_ACE_TYPE
                && a.Mask == RECORDER_AUDIT_MASK
                && flags & want == want
                && flags & SUCCESSFUL_ACCESS_ACE_FLAG != 0
                && flags & INHERITED_ACE.0 as u8 == 0
                && unsafe { EqualSid(PSID(&a.SidStart as *const u32 as *mut _), everyone.psid()) }
                    .is_ok()
        })
        .map(|(i, _)| i)
        .collect()
}

/// Whether ABA's recorder rule is on dir.
pub fn has_recorder_audit(dir: &str) -> anyhow::Result<bool> {
    let sd = get_sacl(dir)?;
    Ok(!recorder_aces(sd.sacl).is_empty())
}

/// Adds ABA's recorder rule to dir (if it isn't there), keeping any audit
/// rules the folder has. Windows passes it on to the files directly in the
/// folder, the ones there now and every new one.
pub fn set_recorder_audit(dir: &str) -> anyhow::Result<()> {
    let sd = get_sacl(dir)?;
    if !recorder_aces(sd.sacl).is_empty() {
        return Ok(());
    }
    let old = (!sd.sacl.is_null()).then_some(sd.sacl as *const ACL);
    let acl = audit_acl(RECORDER_AUDIT_MASK, RECORDER_INHERIT, old)?;
    set_sacl(dir, SACL_SECURITY_INFORMATION, &acl)
}

/// Removes ABA's recorder rule from dir (and so from the files in it), and
/// nothing else.
pub fn clear_recorder_audit(dir: &str) -> anyhow::Result<()> {
    let sd = get_sacl(dir)?;
    let idx = recorder_aces(sd.sacl);
    if idx.is_empty() {
        return Ok(());
    }
    // SAFETY: copy the SACL into our own buffer before deleting from it.
    let size = unsafe { (*sd.sacl).AclSize } as usize;
    let mut buf = vec![0u64; size.div_ceil(8)];
    unsafe {
        std::ptr::copy_nonoverlapping(sd.sacl as *const u8, buf.as_mut_ptr() as *mut u8, size)
    };
    let acl = Acl::Owned(buf);
    for &i in idx.iter().rev() {
        // SAFETY: acl is our valid copy; indexes come from it.
        unsafe { DeleteAce(acl.as_ptr() as *mut ACL, i)? };
    }
    set_sacl(dir, SACL_SECURITY_INFORMATION, &acl)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_acl_header() {
        let a = empty_acl();
        let h = a.header();
        assert_eq!((h.AclRevision, h.AclSize, h.AceCount), (2, 8, 0));
    }

    #[test]
    fn access_masks() {
        assert!(access_mask_is_read(FILE_EXECUTE) && access_mask_is_read(FILE_READ_DATA));
        assert!(access_mask_is_write(FILE_APPEND_DATA) && !access_mask_is_write(FILE_READ_DATA));
        assert!(access_mask_is_delete(ACCESS_DELETE) && !access_mask_is_delete(FILE_WRITE_DATA));
    }

    #[test]
    fn current_user() {
        let (sid, name) = current_user_sid().unwrap();
        assert!(sid.starts_with("S-1-"), "{sid}");
        assert!(name.contains('\\'), "{name}");
    }
}
