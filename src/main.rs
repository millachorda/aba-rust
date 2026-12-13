// ABA (A Better Antivirus), Rust port for Windows.
// Copyright (C) 2026 Vulnix (original Go code). Derived work, GPL-3.0. See LICENSE.

//! Command aba catches infostealers in the act: it plants decoy files and
//! fake app data, watches them with Windows file auditing, and freezes and
//! cuts off anything suspicious that reads them.

/// Set by the release build (Go: `-ldflags "-X main.version=v0.1.0"`):
/// `ABA_VERSION=v0.1.0 cargo build --release`.
const VERSION: &str = match option_env!("ABA_VERSION") {
    Some(v) => v,
    None => "dev",
};

fn main() {
    aba::cli::set_version(VERSION);
    std::process::exit(aba::cli::execute());
}
