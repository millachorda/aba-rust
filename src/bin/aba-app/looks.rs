//! Theme, language and text size (Go: main.looks, Prefs, systemTheme,
//! systemLanguages, resolveLang, i18n.match). Saved in the app folder when
//! that can be written (administrators); otherwise they last until the app
//! closes.

use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use aba::appapi::types::{Prefs, PrefsResult};

use crate::files;

/// Text sizes the page offers (Settings › Display).
const ZOOMS: [i64; 5] = [100, 125, 150, 175, 200];

pub struct Looks {
    prefs: Mutex<Prefs>,
    system_langs: Vec<String>,
    system_theme: String,
}

#[derive(Serialize, Deserialize)]
struct File {
    theme: String,
    lang: String,
    zoom: i64,
}

pub fn default_prefs() -> Prefs {
    Prefs {
        theme: "system".into(),
        lang: "system".into(),
        zoom: 100,
    }
}

/// clean is Go's Prefs.clean: unknown values go back to the defaults.
pub fn clean(mut p: Prefs) -> Prefs {
    if !matches!(p.theme.as_str(), "system" | "dark" | "light") {
        p.theme = "system".into();
    }
    if p.lang != "system" && i18n_match(&p.lang).is_none() {
        p.lang = "system".into();
    }
    if !ZOOMS.contains(&p.zoom) {
        p.zoom = 100;
    }
    p
}

/// valid is Go's Prefs.valid: what SetPrefs accepts.
pub fn valid(p: &Prefs) -> bool {
    matches!(p.theme.as_str(), "system" | "dark" | "light")
        && (p.lang == "system" || i18n_match(&p.lang).is_some())
        && ZOOMS.contains(&p.zoom)
}

/// i18n_match maps a language tag ("es-ES", "pt_BR", "de") to one the page
/// has (Go: i18n.match).
pub fn i18n_match(tag: &str) -> Option<&'static str> {
    let t = tag
        .split(['.', '@'])
        .next()
        .unwrap_or("")
        .replace('_', "-")
        .to_lowercase();
    let primary = t.split('-').next().unwrap_or("");
    match primary {
        "en" => Some("en"),
        "es" => Some("es"),
        "de" => Some("de"),
        "fr" => Some("fr"),
        "pt" => Some("pt-BR"),
        _ => None,
    }
}

impl Looks {
    pub fn new() -> Looks {
        let saved = std::fs::read(files::prefs_file())
            .ok()
            .and_then(|b| serde_json::from_slice::<File>(&b).ok())
            .map(|f| {
                clean(Prefs {
                    theme: f.theme,
                    lang: f.lang,
                    zoom: f.zoom,
                })
            })
            .unwrap_or_else(default_prefs);
        Looks {
            prefs: Mutex::new(saved),
            system_langs: system_languages(),
            system_theme: system_theme(),
        }
    }

    pub fn prefs(&self) -> Prefs {
        self.prefs
            .lock()
            .map(|p| p.clone())
            .unwrap_or_else(|_| default_prefs())
    }

    pub fn system_theme(&self) -> String {
        self.system_theme.clone()
    }

    /// lang is the page's language: the chosen one, else Windows' first
    /// display language the page has, else English.
    pub fn lang(&self) -> String {
        let p = self.prefs();
        if p.lang != "system"
            && let Some(l) = i18n_match(&p.lang)
        {
            return l.into();
        }
        self.system_langs
            .iter()
            .find_map(|l| i18n_match(l))
            .unwrap_or("en")
            .into()
    }

    /// set is SetPrefs: invalid choices change nothing.
    pub fn set(&self, theme: &str, lang: &str, zoom: i64) -> PrefsResult {
        let p = Prefs {
            theme: theme.into(),
            lang: lang.into(),
            zoom,
        };
        if !valid(&p) {
            return PrefsResult {
                saved: false,
                lang: self.lang(),
            };
        }
        if let Ok(mut cur) = self.prefs.lock() {
            *cur = p.clone();
        }
        let f = File {
            theme: p.theme,
            lang: p.lang,
            zoom: p.zoom,
        };
        let saved = serde_json::to_vec_pretty(&f)
            .ok()
            .is_some_and(|b| files::write_atomic(&files::prefs_file(), &b).is_ok());
        PrefsResult {
            saved,
            lang: self.lang(),
        }
    }
}

/// Windows' "dark" or "light" app mode.
fn system_theme() -> String {
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
    use windows::core::w;
    let mut v: u32 = 1;
    let mut n = 4u32;
    // SAFETY: reads one DWORD into v.
    let r = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
            w!("AppsUseLightTheme"),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut v as *mut u32 as *mut _),
            Some(&mut n),
        )
    };
    if r.is_ok() && v != 0 { "light" } else { "dark" }.into()
}

/// The user's display languages, most wanted first.
fn system_languages() -> Vec<String> {
    use windows::Win32::Globalization::{GetUserPreferredUILanguages, MUI_LANGUAGE_NAME};
    use windows::core::PWSTR;
    let (mut count, mut len) = (0u32, 0u32);
    // SAFETY: first call sizes the buffer, second fills it.
    unsafe {
        if GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut count, None, &mut len).is_err() {
            return Vec::new();
        }
        let mut buf = vec![0u16; len as usize];
        if GetUserPreferredUILanguages(
            MUI_LANGUAGE_NAME,
            &mut count,
            Some(PWSTR(buf.as_mut_ptr())),
            &mut len,
        )
        .is_err()
        {
            return Vec::new();
        }
        buf.split(|c| *c == 0)
            .filter(|s| !s.is_empty())
            .map(String::from_utf16_lossy)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn languages() {
        assert_eq!(i18n_match("es-ES"), Some("es"));
        assert_eq!(i18n_match("pt_BR"), Some("pt-BR"));
        assert_eq!(i18n_match("pt-PT"), Some("pt-BR"));
        assert_eq!(i18n_match("en-US.UTF-8"), Some("en"));
        assert_eq!(i18n_match("ja-JP"), None);
    }

    #[test]
    fn cleaning() {
        let p = clean(Prefs {
            theme: "pink".into(),
            lang: "xx".into(),
            zoom: 3,
        });
        assert_eq!(
            (p.theme.as_str(), p.lang.as_str(), p.zoom),
            ("system", "system", 100)
        );
        assert!(valid(&Prefs {
            theme: "dark".into(),
            lang: "fr".into(),
            zoom: 175
        }));
    }
}
