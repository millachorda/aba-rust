//! The little that every OS-specific piece of ABA shares (Go: `internal/platform`).
//!
//! The Go code is split into a core that is the same everywhere and a backend
//! per operating system. This port is Windows-only, so only the Windows words
//! are kept.

use std::fmt;

/// What ABA calls the computer it runs on, in the middle of a sentence.
pub const PC: &str = "PC";

/// The last thing to do after a critical detection.
pub const CLEANUP_STEP: &str = "Run a Microsoft Defender Offline scan, then strongly consider resetting Windows: stealers often drop more malware.";

/// This operating system's name the way people write it.
pub fn os_name() -> &'static str {
    "Windows"
}

/// What the parts of ABA that haven't been written for this operating system
/// return (Go: `ErrUnsupported`, wrapped by `Unsupported(what)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsupported(pub String);

impl fmt::Display for Unsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            write!(f, "not supported on {} yet", os_name())
        } else {
            write!(f, "{} is not supported on {} yet", self.0, os_name())
        }
    }
}

impl std::error::Error for Unsupported {}

/// `Unsupported` saying what was asked for: "freezing a process is not
/// supported on Windows yet".
pub fn unsupported(what: &str) -> Unsupported {
    Unsupported(what.to_string())
}

/// s with its first letter capitalised, to start a sentence with.
pub fn capital(s: &str) -> String {
    match s.as_bytes().first() {
        Some(c) if c.is_ascii_lowercase() => {
            let mut out = String::with_capacity(s.len());
            out.push(c.to_ascii_uppercase() as char);
            out.push_str(&s[1..]);
            out
        }
        _ => s.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capital_and_unsupported() {
        assert_eq!(capital("freezing"), "Freezing");
        assert_eq!(capital("Éa"), "Éa");
        assert_eq!(capital(""), "");
        assert_eq!(
            unsupported("freezing a process").to_string(),
            "freezing a process is not supported on Windows yet"
        );
    }
}
