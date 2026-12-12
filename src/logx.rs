//! A tiny size-capped file logger for the service (Go: `internal/logx`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::sync::Mutex;

pub struct Logger {
    mu: Mutex<()>,
    path: String,
    max: u64,
    echo: bool,
}

impl Logger {
    pub fn new(path: &str, echo: bool) -> Logger {
        Logger {
            mu: Mutex::new(()),
            path: path.to_string(),
            max: 5 << 20,
            echo,
        }
    }

    /// Go: `Printf`. Use with `format_args!`, or the `logf!` macro.
    pub fn printf(&self, args: std::fmt::Arguments<'_>) {
        let line = format!(
            "{}{}\n",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f "),
            args
        );
        let _g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        if self.echo {
            print!("{line}");
        }
        if fs::metadata(&self.path).is_ok_and(|m| m.len() > self.max) {
            let old = format!("{}.1", self.path);
            let _ = fs::remove_file(&old);
            let _ = fs::rename(&self.path, &old);
        }
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = f.write_all(line.as_bytes());
        }
    }
}

/// `logf!(logger, "fmt", args...)` is Go's `logger.Printf("fmt", args...)`.
#[macro_export]
macro_rules! logf {
    ($l:expr, $($arg:tt)*) => { $l.printf(format_args!($($arg)*)) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_and_rotates() {
        let dir = std::env::temp_dir().join(format!("aba-logx-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("service.log");
        let p = p.to_str().unwrap();
        let mut l = Logger::new(p, false);
        l.max = 10;
        crate::logf!(l, "hello {}", 1);
        assert!(fs::read_to_string(p).unwrap().ends_with(" hello 1\n"));
        crate::logf!(l, "second");
        assert!(
            fs::read_to_string(format!("{p}.1"))
                .unwrap()
                .contains("hello 1")
        );
        assert!(fs::read_to_string(p).unwrap().contains("second"));
        let _ = fs::remove_dir_all(&dir);
    }
}
