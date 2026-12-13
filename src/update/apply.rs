//! Installing a downloaded update (Go: apply.go, dir_windows.go).

use std::fmt;
use std::fs;

use anyhow::{Context, bail};

use super::pools_beside;
use crate::{gofs, install, minertrap, paths, svcctl};

/// Dir holds downloaded updates and the rollback copy, somewhere only
/// administrators and the service can write to: in the program's own folder,
/// which only administrators can write to.
pub fn dir() -> String {
    gofs::j(&[&paths::install_dir(), "updates"])
}

/// Apply installs the verified exe at src as the CLI and the service binary,
/// then restarts the service. If the new service doesn't come up, the
/// previous binaries are put back and restarted.
pub fn apply(src: &str, logf: Option<&dyn Fn(fmt::Arguments<'_>)>) -> anyhow::Result<()> {
    let logf = |a: fmt::Arguments<'_>| {
        if let Some(f) = logf {
            f(a)
        }
    };
    if !paths::under(src, &dir()) {
        bail!(
            "refusing to install {src}: updates must come from {}",
            dir()
        );
    }
    let backup = gofs::j(&[&dir(), "rollback.exe"]);
    if fs::metadata(paths::installed_service()).is_ok() {
        install::copy_file(&paths::installed_service(), &backup)
            .context("back up the current version")?;
    }
    let swap = |from: &str| -> anyhow::Result<()> {
        for dst in [paths::installed_cli(), paths::installed_service()] {
            install::copy_file(from, &dst).with_context(|| dst.clone())?;
        }
        Ok(())
    };
    svcctl::stop().context("stop the service")?;
    if let Err(e) = swap(src) {
        logf(format_args!(
            "update: install failed ({e:#}); restoring the previous version"
        ));
        let _ = swap(&backup);
        let _ = svcctl::start();
        return Err(e);
    }
    // The list of mining pools that came with it (download checked it like
    // the exe). Without one the service fetches its own (see minertrap).
    let pools = pools_beside(src);
    if fs::metadata(&pools).is_ok()
        && let Err(e) = install::copy_file(&pools, &minertrap::pools_file())
    {
        logf(format_args!(
            "update: the list of mining pools wasn't installed: {e:#}"
        ));
    }
    if let Err(err) = svcctl::start() {
        logf(format_args!(
            "update: new version did not start ({err:#}); rolling back"
        ));
        if let Err(e) = swap(&backup) {
            logf(format_args!("update: rollback copy failed: {e:#}"));
        }
        if let Err(e) = svcctl::start() {
            logf(format_args!(
                "update: previous version did not start either: {e:#}"
            ));
        }
        return Err(
            err.context("the new version failed to start, so the previous one was restored")
        );
    }
    Ok(())
}

/// Cleanup removes old downloads, keeping keep (the file in use, if any) and
/// the rollback copy.
pub fn cleanup(keep: &str) {
    cleanup_in(&dir(), keep)
}

fn cleanup_in(dir: &str, keep: &str) {
    let mut files = gofs::glob(&gofs::j(&[dir, "aba-*.exe*"]));
    files.extend(gofs::glob(&gofs::j(&[dir, "aba-*.pools.txt*"])));
    for f in files {
        if !keep.is_empty() && (paths::same(&f, keep) || paths::same(&f, &pools_beside(keep))) {
            continue;
        }
        if f.to_lowercase().ends_with("rollback.exe") {
            continue;
        }
        let _ = fs::remove_file(&f);
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    /// Not in Go: cleanup on a temporary folder (the real one is Program Files).
    #[test]
    fn cleanup_keeps_the_file_in_use_and_its_list() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().to_string_lossy().to_string();
        let names = [
            "aba-v1.0.0.exe",
            "aba-v1.0.0.pools.txt",
            "aba-v1.1.0.exe",
            "aba-v1.1.0.pools.txt",
            "aba-v1.1.0.exe.part",
            "rollback.exe",
            "other.txt",
        ];
        for n in names {
            fs::write(gofs::j(&[&d, n]), b"x").unwrap();
        }
        cleanup_in(&d, &gofs::j(&[&d, "aba-v1.1.0.exe"]));
        let mut left: Vec<String> = fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        left.sort();
        assert_eq!(
            left,
            [
                "aba-v1.1.0.exe",
                "aba-v1.1.0.pools.txt",
                "other.txt",
                "rollback.exe"
            ]
        );
    }
}
