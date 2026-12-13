//! THROWAWAY stub of core's elevate.rs (Go elevate.go).

use std::sync::atomic::AtomicBool;

/// noPause: this command's window closes at the end, even where it would
/// otherwise wait for Enter (started from the Start menu), unless it failed.
pub(super) static NO_PAUSE: AtomicBool = AtomicBool::new(false);
