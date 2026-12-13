//! The registry calls `install` and `minertrap` share (Go's
//! `golang.org/x/sys/windows/registry`).

use anyhow::bail;
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, WIN32_ERROR,
};
use windows::Win32::System::Registry::{
    HKEY, KEY_ALL_ACCESS, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_OPTION_NON_VOLATILE,
    REG_QWORD, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW, RegDeleteKeyW,
    RegDeleteValueW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows::core::{HSTRING, PWSTR};

fn win(r: WIN32_ERROR) -> windows::core::Result<()> {
    if r == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(r.into())
    }
}

/// A Win32 error with what it was about.
pub(crate) fn win_err(e: windows::core::Error, what: &str) -> anyhow::Error {
    anyhow::Error::new(e).context(what.to_string())
}

/// Go's `registry.ErrNotExist`.
pub(crate) fn not_exist(e: &windows::core::Error) -> bool {
    e.code() == ERROR_FILE_NOT_FOUND.to_hresult()
}

/// Deletes key `name` under `parent` (it must have no subkeys): `registry.DeleteKey`.
pub(crate) fn delete_key(parent: HKEY, name: &str) -> windows::core::Result<()> {
    // SAFETY: plain Win32 call.
    win(unsafe { RegDeleteKeyW(parent, &HSTRING::from(name)) })
}

pub(crate) fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// REG_MULTI_SZ: each string and its NUL, then one more NUL (Go: `SetStringsValue`).
pub(crate) fn encode_multi_sz(list: &[String]) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    for s in list {
        if s.contains('\0') {
            bail!("a registry string can't hold a NUL");
        }
        out.extend(utf16z(s));
    }
    out.extend([0, 0]);
    Ok(out)
}

/// Reads REG_MULTI_SZ data back (Go: `GetStringsValue`): the strings ended by a NUL.
pub(crate) fn decode_multi_sz(data: &[u16]) -> Vec<String> {
    let p = data.strip_suffix(&[0]).unwrap_or(data); // the last terminating NUL
    let mut out = Vec::new();
    let mut from = 0;
    for (i, &c) in p.iter().enumerate() {
        if c == 0 {
            out.push(String::from_utf16_lossy(&p[from..i]));
            from = i + 1;
        }
    }
    out
}

/// An open registry key, closed when dropped (Go's `registry.Key`).
pub(crate) struct Key(pub(crate) HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: self.0 was opened by RegOpenKeyExW or RegCreateKeyExW.
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

impl Key {
    pub(crate) fn open(parent: HKEY, path: &str, sam: REG_SAM_FLAGS) -> windows::core::Result<Key> {
        let mut k = HKEY::default();
        // SAFETY: k is a valid out pointer.
        win(unsafe { RegOpenKeyExW(parent, &HSTRING::from(path), None, sam, &mut k) })?;
        Ok(Key(k))
    }

    /// Opens or creates `path` with full access.
    pub(crate) fn create(parent: HKEY, path: &str) -> anyhow::Result<Key> {
        Key::create_with(parent, path, KEY_ALL_ACCESS).map_err(|e| win_err(e, path))
    }

    /// Opens or creates `path` with the access `sam` asks for.
    pub(crate) fn create_with(
        parent: HKEY,
        path: &str,
        sam: REG_SAM_FLAGS,
    ) -> windows::core::Result<Key> {
        let mut k = HKEY::default();
        // SAFETY: k is a valid out pointer.
        win(unsafe {
            RegCreateKeyExW(
                parent,
                &HSTRING::from(path),
                None,
                None,
                REG_OPTION_NON_VOLATILE,
                sam,
                None,
                &mut k,
                None,
            )
        })?;
        Ok(Key(k))
    }

    pub(crate) fn sub_key_names(&self) -> anyhow::Result<Vec<String>> {
        let mut out = Vec::new();
        let mut buf = [0u16; 256]; // key names are at most 255 characters
        for i in 0.. {
            let mut n = buf.len() as u32;
            // SAFETY: buf holds n characters.
            let r = unsafe {
                RegEnumKeyExW(
                    self.0,
                    i,
                    Some(PWSTR(buf.as_mut_ptr())),
                    &mut n,
                    None,
                    None,
                    None,
                    None,
                )
            };
            match r {
                ERROR_SUCCESS => out.push(String::from_utf16_lossy(&buf[..n as usize])),
                ERROR_NO_MORE_ITEMS => break,
                e => return Err(win_err(e.into(), "enumerating registry keys")),
            }
        }
        Ok(out)
    }

    pub(crate) fn delete_sub_key(&self, name: &str) -> anyhow::Result<()> {
        delete_key(self.0, name).map_err(|e| win_err(e, name))
    }

    fn query(&self, name: &str) -> windows::core::Result<(Vec<u8>, REG_VALUE_TYPE)> {
        let name = HSTRING::from(name);
        let (mut typ, mut n) = (REG_VALUE_TYPE::default(), 0u32);
        // SAFETY: first call sizes, second fills a buffer of n bytes.
        unsafe {
            win(RegQueryValueExW(
                self.0,
                &name,
                None,
                Some(&mut typ),
                None,
                Some(&mut n),
            ))?;
            let mut buf = vec![0u8; n as usize];
            win(RegQueryValueExW(
                self.0,
                &name,
                None,
                Some(&mut typ),
                Some(buf.as_mut_ptr()),
                Some(&mut n),
            ))?;
            buf.truncate(n as usize);
            Ok((buf, typ))
        }
    }

    fn utf16(b: &[u8]) -> Vec<u16> {
        b.as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect()
    }

    /// `GetStringValue`: a REG_SZ or REG_EXPAND_SZ value up to its first NUL,
    /// and which of the two it is.
    pub(crate) fn get_string_value(&self, name: &str) -> anyhow::Result<(String, REG_VALUE_TYPE)> {
        let (b, typ) = self.query(name)?;
        if typ != REG_SZ && typ != REG_EXPAND_SZ {
            bail!("registry value {name} is not a string");
        }
        let w = Key::utf16(&b);
        let end = w.iter().position(|&c| c == 0).unwrap_or(w.len());
        Ok((String::from_utf16_lossy(&w[..end]), typ))
    }

    /// A REG_SZ value (not REG_EXPAND_SZ), up to its first NUL.
    pub(crate) fn get_string(&self, name: &str) -> Option<String> {
        match self.get_string_value(name) {
            Ok((s, REG_SZ)) => Some(s),
            _ => None,
        }
    }

    pub(crate) fn get_strings(&self, name: &str) -> Option<Vec<String>> {
        match self.query(name).ok()? {
            (b, REG_MULTI_SZ) => Some(decode_multi_sz(&Key::utf16(&b))),
            _ => None,
        }
    }

    /// `GetIntegerValue`: a REG_DWORD or REG_QWORD value of exactly 4 or 8 bytes.
    pub(crate) fn get_integer(&self, name: &str) -> anyhow::Result<u64> {
        match self.query(name)? {
            (b, REG_DWORD) if b.len() == 4 => {
                Ok(u64::from(u32::from_le_bytes(b.try_into().unwrap())))
            }
            (b, REG_QWORD) if b.len() == 8 => Ok(u64::from_le_bytes(b.try_into().unwrap())),
            _ => bail!("registry value {name} is not an integer"),
        }
    }

    pub(crate) fn get_int(&self, name: &str) -> Option<u64> {
        self.get_integer(name).ok()
    }

    fn set_value(&self, name: &str, typ: REG_VALUE_TYPE, data: &[u8]) -> windows::core::Result<()> {
        // SAFETY: data is a valid slice.
        win(unsafe { RegSetValueExW(self.0, &HSTRING::from(name), None, typ, Some(data)) })
    }

    pub(crate) fn set(&self, name: &str, typ: REG_VALUE_TYPE, data: &[u8]) -> anyhow::Result<()> {
        self.set_value(name, typ, data)
            .map_err(|e| win_err(e, name))
    }

    /// A REG_SZ or REG_EXPAND_SZ value.
    pub(crate) fn set_wide(
        &self,
        name: &str,
        typ: REG_VALUE_TYPE,
        v: &str,
    ) -> windows::core::Result<()> {
        self.set_value(name, typ, &utf16z(v))
    }

    pub(crate) fn set_string(&self, name: &str, v: &str) -> windows::core::Result<()> {
        self.set_wide(name, REG_SZ, v)
    }

    pub(crate) fn set_dword(&self, name: &str, v: u32) -> windows::core::Result<()> {
        self.set_value(name, REG_DWORD, &v.to_le_bytes())
    }

    /// Deletes one value: `registry.Key.DeleteValue`.
    pub(crate) fn delete_value(&self, name: &str) -> windows::core::Result<()> {
        // SAFETY: plain Win32 call.
        win(unsafe { RegDeleteValueW(self.0, &HSTRING::from(name)) })
    }
}

/// Under a throwaway `HKCU\Software\ABA-test-regkey-<pid>` key, never anything real.
#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, REG_EXPAND_SZ};

    #[test]
    fn round_trip() {
        let hkcu = HKEY_CURRENT_USER;
        let base = format!(r"Software\ABA-test-regkey-{}", std::process::id());
        let k = Key::create(hkcu, &format!(r"{base}\sub")).unwrap();
        let list = vec!["a.example".to_string(), "ü".into()];
        k.set("m", REG_MULTI_SZ, &encode_multi_sz(&list).unwrap())
            .unwrap();
        k.set_string("s", "x").unwrap();
        k.set_wide("e", REG_EXPAND_SZ, "%TEMP%").unwrap();
        k.set_dword("d", 8).unwrap();
        k.set("short", REG_DWORD, &[1, 0]).unwrap();
        assert_eq!(k.get_strings("m"), Some(list));
        assert_eq!(k.get_string("s").as_deref(), Some("x"));
        assert_eq!(
            k.get_string("e"),
            None,
            "REG_EXPAND_SZ isn't a plain string"
        );
        assert_eq!(
            k.get_string_value("e").unwrap(),
            ("%TEMP%".into(), REG_EXPAND_SZ)
        );
        assert_eq!(k.get_int("d"), Some(8));
        assert_eq!(k.get_int("short"), None);
        drop(k);
        let b = Key::open(hkcu, &base, KEY_ALL_ACCESS).unwrap();
        assert_eq!(b.sub_key_names().unwrap(), ["sub"]);
        b.delete_sub_key("sub").unwrap();
        assert!(b.sub_key_names().unwrap().is_empty());
        drop(b);
        delete_key(hkcu, &base).unwrap();
        assert!(not_exist(
            &Key::open(hkcu, &base, KEY_ALL_ACCESS).err().unwrap()
        ));
    }
}
