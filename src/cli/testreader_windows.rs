// STUB (cli core branch): the real file comes from the "tools" agent at merge.

/// The running fake stealer (Go: testReader).
pub(super) struct TestReader {
    pub(super) pid: u32,
    /// how it was started
    pub(super) r#as: String,
}

impl TestReader {
    /// Ends the fake stealer (if it's still there) and deletes its file.
    pub(super) fn close(&mut self) {}

    /// close, then delete the file (it can linger for a moment).
    pub(super) fn close_and_remove(&mut self) {}
}

/// Writes a copy of this program (self_) into Temp and starts it as
/// `test-reader <target>` (Go: startTestReader).
pub(super) fn start_test_reader(_self_: &[u8], _target: &str) -> anyhow::Result<TestReader> {
    anyhow::bail!("stub")
}
