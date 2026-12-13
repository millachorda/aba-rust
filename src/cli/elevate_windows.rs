//! Throwaway stub (port/cli-tools only): the core port owns the real file.
#![allow(dead_code)]

pub(super) fn require_admin() -> anyhow::Result<()> {
    Ok(())
}

pub(super) fn require_admin_quietly(_why: &str) -> anyhow::Result<()> {
    Ok(())
}
