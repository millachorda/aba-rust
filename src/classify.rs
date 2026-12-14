//! Package classify decides how suspicious a bait reader is.
//!
//! The key insight: stealers almost always run as unsigned executables from
//! user-writable folders (Temp, AppData, Downloads), or through script hosts and
//! "living off the land" binaries. Malware without admin rights cannot write to
//! Program Files or Windows, so location + signature is a strong, cheap signal.
//!
//! The reasoning in this file is the same on every operating system: your own
//! rules, the built-in exceptions, the real app reading its own decoy, script
//! hosts and runtimes, then where the program lives and who vouches for it.
//! What differs is the data it reasons with (Go's rules_<os>.go, Windows part
//! below): which programs are script hosts and runtimes, which folders only
//! administrators can write to, what the operating system's own programs look
//! like, how paths and command lines are written, and the wording of the final
//! verdict.

use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::config::{IgnoreRule, TIER_CRITICAL, TIER_INFO, TIER_WARN, Tier};
use crate::gojson::null_default;
use crate::paths;
use crate::provenance::Provenance;

/// Bait is what the classifier needs to know about the touched bait.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bait {
    pub id: String,
    /// Genuine app executables for a decoy (lowercase).
    pub owner_exes: Vec<String>,
    /// Substring of the genuine app's signer.
    pub owner_signer: String,
    /// OwnerDirs are the folders the genuine app installs into. Its name and
    /// signature aren't enough to be "the real app": anyone can copy the
    /// genuine, signed executable somewhere else and run their own DLL in it.
    /// (Program Files always counts. Empty: any location.)
    pub owner_dirs: Vec<String>,
    /// Unadopted: the bait is a fake profile inside the real app's own data
    /// that the app hasn't taken up. The app has no reason to open it, so its
    /// read isn't "the owner reading its own data".
    pub unadopted: bool,
    /// Read by a vendor SDK's default credential lookup (see baits.Spec).
    pub shared_sdk: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Verdict {
    #[serde(rename = "tier")]
    pub tier: Tier,
    #[serde(rename = "ignored", skip_serializing_if = "is_false")]
    pub ignored: bool,
    #[serde(
        rename = "reasons",
        deserialize_with = "null_default",
        serialize_with = "crate::gojson::nil_if_empty"
    )]
    pub reasons: Vec<String>,
    /// The real app this decoy imitates is now installed.
    #[serde(rename = "decoyOwner", skip_serializing_if = "is_false")]
    pub decoy_owner: bool,
    /// Defender / Windows Search: never escalated.
    #[serde(rename = "builtin", skip_serializing_if = "is_false")]
    pub builtin: bool,
    /// Ignored because of one of your rules.
    #[serde(rename = "byRule", skip_serializing_if = "is_false")]
    pub by_rule: bool,
    /// Bait IDs it went through (a sweep: several apps' data).
    #[serde(
        rename = "swept",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub swept: Vec<String>,
    /// It used a trick meant to dodge detection.
    #[serde(rename = "evasion", skip_serializing_if = "is_false")]
    pub evasion: bool,
    /// Host: the genuine browser opened a fake profile it doesn't know (see
    /// Bait.Unadopted): something is running inside it. What the engine does
    /// about that depends on which browser it is: one started hidden, suspended
    /// or by an untrusted program is a stealer's throwaway copy, the window
    /// you're using is yours (see engine's host policy).
    #[serde(rename = "host", skip_serializing_if = "is_false")]
    pub host: bool,
    /// KeepRunning: never freeze or kill it, whatever the response for its
    /// tier says (it's the browser you're using: its internet is cut instead).
    /// Only the engine sets it, for a Host verdict.
    #[serde(rename = "keepRunning", skip_serializing_if = "is_false")]
    pub keep_running: bool,
    #[serde(rename = "onScreen", skip_serializing_if = "is_false")]
    pub on_screen: bool,
    #[serde(rename = "startedBy", skip_serializing_if = "String::is_empty")]
    pub started_by: String,
    #[serde(rename = "startedWhere", skip_serializing_if = "String::is_empty")]
    pub started_where: String,
    // guess: Go has `agent,omitempty` here too; not in the list this port adds.
    #[serde(rename = "noStop", skip_serializing_if = "is_false")]
    pub no_stop: bool,
    #[serde(rename = "elevation", skip_serializing_if = "String::is_empty")]
    pub elevation: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn verdict(tier: Tier, reasons: Vec<String>) -> Verdict {
    Verdict {
        tier,
        reasons,
        ..Default::default()
    }
}

/// ScriptHost reports whether name (an executable's file name) runs code it's
/// given: what it does depends on the script, not on the program.
pub fn script_host(name: &str) -> bool {
    let n = base(name).to_lowercase();
    LOLBINS.contains(n.as_str()) || RUNTIMES.contains(n.as_str())
}

/// location is where a program lives, as far as who could have put it there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Location {
    /// No file: the kernel itself.
    Kernel,
    /// The operating system's own folder.
    System,
    /// Where software gets installed, with administrator rights.
    ProgramFiles,
    /// Anywhere a program running as you can write.
    UserWritable,
}

/// A probe on a file (Go's `func(image string) string`).
pub type HashProbe = Box<dyn Fn(&str) -> String + Send + Sync>;
/// A probe on a process (Go's `func(pid uint32) string`).
pub type CommandLineProbe = Box<dyn Fn(u32) -> String + Send + Sync>;
/// A probe on a process (Go's `func(pid uint32) bool`).
pub type UserSessionProbe = Box<dyn Fn(u32) -> bool + Send + Sync>;

/// Classifier holds the environment and user rules.
#[derive(Default)]
pub struct Classifier {
    pub env: Env,
    pub ignore: Vec<IgnoreRule>,
    /// Optional probes (None: unknown). Hash returns a file's SHA-256 (for rules
    /// pinned to one file), CommandLine a process's command line (for rules
    /// pinned to one script), UserSession whether it runs in a user's session.
    pub hash: Option<HashProbe>,
    pub command_line: Option<CommandLineProbe>,
    pub user_session: Option<UserSessionProbe>,
}

impl Classifier {
    /// SweepExempt reports whether a reader may go through many apps' baits:
    /// Defender and Windows Search, or a program you trusted for all baits (e.g. a
    /// backup tool, with `aba ignore add` or by trusting it from a sweep alert).
    /// Rules from trusting an app's single alert cover only that bait, so they
    /// don't exempt it. sig may be None (not checked yet).
    pub fn sweep_exempt(&self, image: &str, pid: u32, sig: Option<&Provenance>) -> bool {
        let signer = sig.map(|s| s.signer.as_str()).unwrap_or("");
        if self.sweeps_allowed(image, pid) {
            return true;
        }
        for p in BUILTIN_IGNORE {
            if glob(&self.env.expand(p), image) && sig.is_none_or(|s| s.valid && os_vendor(signer))
            {
                return true;
            }
        }
        self.ignore.iter().any(|r| {
            r.baits.is_empty() && self.rule_matches(r, image, pid, "", signer, sig.is_some())
        })
    }

    /// HasTricksRule reports whether any of your rules allows evasion-like reads.
    pub fn has_tricks_rule(&self) -> bool {
        self.ignore.iter().any(|r| r.tricks)
    }

    /// TricksAllowed reports whether one of your rules lets this program read
    /// baitID in a way that otherwise counts as evasion (config.IgnoreRule.Tricks).
    /// sig may be None (not checked yet): rules that name a signer then don't match.
    pub fn tricks_allowed(
        &self,
        image: &str,
        pid: u32,
        bait_id: &str,
        sig: Option<&Provenance>,
    ) -> bool {
        let signer = sig.map(|s| s.signer.as_str()).unwrap_or("");
        self.ignore
            .iter()
            .any(|r| r.tricks && self.rule_matches(r, image, pid, bait_id, signer, sig.is_some()))
    }

    /// SystemBinary reports whether image lives where the operating system keeps
    /// its own programs (the Windows folder).
    pub fn system_binary(&self, image: &str) -> bool {
        self.env.locate(image, 1) == Location::System
    }

    /// Prelim is the instant verdict before the (slower) signature check, assuming
    /// the binary is unsigned. Used to decide whether to freeze immediately.
    pub fn prelim(&self, image: &str, pid: u32, bait: &Bait) -> Verdict {
        self.decide(image, pid, bait, None)
    }

    /// Final is the verdict once the signature is known. (`final` is a reserved
    /// word in Rust.)
    pub fn r#final(&self, image: &str, pid: u32, bait: &Bait, sig: &Provenance) -> Verdict {
        self.decide(image, pid, bait, Some(sig))
    }

    fn decide(&self, image: &str, pid: u32, bait: &Bait, sig: Option<&Provenance>) -> Verdict {
        let name = base(image).to_lowercase();
        let valid = sig.is_some_and(|s| s.valid);
        let signer = sig.map(|s| s.signer.as_str()).unwrap_or("");

        for r in &self.ignore {
            if self.rule_matches(r, image, pid, &bait.id, signer, sig.is_some()) {
                let mut why = "matches your ignore rule".to_string();
                if !r.note.is_empty() {
                    why += &format!(" ({})", r.note);
                }
                return Verdict {
                    tier: TIER_INFO,
                    ignored: true,
                    by_rule: true,
                    reasons: vec![why],
                    ..Default::default()
                };
            }
        }
        for p in BUILTIN_IGNORE {
            if glob(&self.env.expand(p), image) && (sig.is_none() || (valid && os_vendor(signer))) {
                return Verdict {
                    tier: TIER_INFO,
                    ignored: true,
                    builtin: true,
                    reasons: vec!["built-in: antivirus / search indexer".into()],
                    ..Default::default()
                };
            }
        }

        let loc = self.env.locate(image, pid);
        if loc == Location::Kernel {
            return verdict(
                TIER_WARN,
                vec!["read by the kernel: usually a remote read over a network share (SMB)".into()],
            );
        }

        if let Some(s) = sig
            && valid
            && !bait.owner_signer.is_empty()
            && contains(&bait.owner_exes, &name)
            && signer
                .to_lowercase()
                .contains(&bait.owner_signer.to_lowercase())
            && self.installed_at(image, &bait.owner_dirs)
        {
            if bait.unadopted {
                return Verdict {
                    tier: TIER_WARN,
                    host: true,
                    reasons: vec![
                        format!(
                            "{name} opened a fake profile that isn't one of its own: the browser only opens the profiles it knows, so this is something else going through its data (an add-on tool, or code running inside it)"
                        ),
                        s.to_string(),
                    ],
                    ..Default::default()
                };
            }
            // A warning, not a note: you should hear about a bait going away. Running
            // the genuine app is also the one way left to make ABA remove a decoy.
            return Verdict {
                tier: TIER_WARN,
                decoy_owner: true,
                reasons: vec![format!(
                    "the genuine {signer} app read its own (decoy) data: it looks like you installed it, so this decoy is being retired. If you didn't install it, something is trying to switch that bait off"
                )],
                ..Default::default()
            };
        }

        // Credential files every SDK reads on startup (~/.aws): a validly signed
        // app doing that is normal. Unsigned programs, script hosts and runtimes
        // still trip it, which is what stealers are.
        if valid
            && bait.shared_sdk
            && !LOLBINS.contains(name.as_str())
            && !RUNTIMES.contains(name.as_str())
        {
            return Verdict {
                tier: TIER_INFO,
                ignored: true,
                reasons: vec![format!(
                    "signed program ({signer}) doing the standard SDK credential lookup"
                )],
                ..Default::default()
            };
        }

        let sig_note = sig.map_or_else(
            || "signature not checked yet".to_string(),
            |s| s.to_string(),
        );

        // Where the program's own file says too little about who is behind a
        // read, the operating system's rules judge first: on Linux a shell or a
        // tool like cat is judged by what started it (byOrigin, rules_<os>.go).
        if let Some(v) = self.by_origin(image, &name, pid, sig, &sig_note) {
            return v;
        }

        if LOLBINS.contains(name.as_str()) {
            return verdict(
                TIER_CRITICAL,
                vec![
                    format!("{name} is a script host / built-in tool that malware commonly abuses"),
                    sig_note,
                ],
            );
        }
        if RUNTIMES.contains(name.as_str()) {
            if valid {
                // The runtime is signed, but the program is the script it runs. One
                // sitting where downloads and double-clicked "games" land (a .jar on
                // the Desktop, a .py in Downloads) is what a stealer looks like.
                if let Some(cl) = &self.command_line {
                    let (script, place) = dropped_script(&cl(pid));
                    if !script.is_empty() {
                        return verdict(
                            TIER_CRITICAL,
                            vec![
                                format!(
                                    "{name} is running {} from your {place}: typical of stealers disguised as games, cheats and tools",
                                    base(&script)
                                ),
                                sig_note,
                            ],
                        );
                    }
                }
                return verdict(
                    TIER_WARN,
                    vec![
                        format!("{name} is a scripting runtime: some script read the bait"),
                        sig_note,
                    ],
                );
            }
            return verdict(
                TIER_CRITICAL,
                vec![format!("unsigned scripting runtime {name}"), sig_note],
            );
        }

        self.by_location(image, &name, pid, loc, sig, sig_note)
    }

    fn rule_matches(
        &self,
        r: &IgnoreRule,
        image: &str,
        pid: u32,
        bait_id: &str,
        signer: &str,
        sig_known: bool,
    ) -> bool {
        if r.path.is_empty() && r.signer.is_empty() && r.sha256.is_empty() {
            return false;
        }
        if !r.covers_bait(bait_id) {
            return false;
        }
        if !r.path.is_empty() && !glob(&r.path, image) {
            return false;
        }
        if !r.signer.is_empty()
            && (!sig_known || !signer.to_lowercase().contains(&r.signer.to_lowercase()))
        {
            return false;
        }
        if !r.sha256.is_empty() {
            match &self.hash {
                Some(h) if equal_fold(&h(image), &r.sha256) => {}
                _ => return false,
            }
        }
        if !r.command_line.is_empty() {
            match &self.command_line {
                Some(cl) if same_command_line(&cl(pid), &r.command_line) => {}
                _ => return false,
            }
        }
        r.command_line.is_empty() && r.dir.is_empty() || self.same_start(r, pid)
    }

    /// OwnerCandidate reports whether image could be the genuine app the bait
    /// imitates, going by its name and folder alone (its signature not checked
    /// yet): what Prelim can't tell from a copy dropped elsewhere.
    pub fn owner_candidate(&self, image: &str, bait: &Bait) -> bool {
        !image.is_empty()
            && contains(&bait.owner_exes, &base(image).to_lowercase())
            && self.installed_at(image, &bait.owner_dirs)
    }

    /// installedAt reports whether image sits where the genuine app installs:
    /// under one of dirs, or anywhere in Program Files.
    fn installed_at(&self, image: &str, dirs: &[String]) -> bool {
        if dirs.is_empty() || self.env.locate(image, 1) == Location::ProgramFiles {
            return true;
        }
        dirs.iter().any(|d| paths::under(image, d))
    }

    /// UserWritable reports whether image lives outside the folders only
    /// administrators can write to (Windows, Program Files).
    pub fn user_writable(&self, image: &str) -> bool {
        self.env.locate(image, 1) == Location::UserWritable
    }
}

/// OSVendorSigned reports whether sig is a valid signature of the operating
/// system's own maker (Microsoft on Windows, Apple on macOS).
pub fn os_vendor_signed(sig: &Provenance) -> bool {
    sig.valid && os_vendor(&sig.signer)
}

/// SameCommandLine compares command lines, ignoring outer spaces, and case
/// where the operating system's file names do (on Linux a command naming
/// /home/u/Notes isn't the one naming /home/u/notes).
pub fn same_command_line(a: &str, b: &str) -> bool {
    let (a, b) = (go_trim_space(a), go_trim_space(b));
    if a.is_empty() {
        return false;
    }
    if paths::folds_case() {
        return equal_fold(a, b);
    }
    a == b
}

/// Go's `strings.TrimSpace` (ASCII and Unicode White_Space).
fn go_trim_space(s: &str) -> &str {
    s.trim_matches(char::is_whitespace)
}

/// Go's `strings.EqualFold`.
fn equal_fold(a: &str, b: &str) -> bool {
    a == b || a.to_lowercase() == b.to_lowercase()
}

fn contains(xs: &[String], x: &str) -> bool {
    xs.iter().any(|v| equal_fold(v, x))
}

fn short_dir(image: &str) -> String {
    dir(image)
}

fn is_sep(c: char) -> bool {
    c == '\\' || c == '/'
}

/// Go's `filepath.Base` on Windows.
fn base(p: &str) -> &str {
    if p.is_empty() {
        return ".";
    }
    let p = p.trim_end_matches(is_sep);
    // Strip a drive letter (a UNC volume ends in a separator-free last part anyway).
    let p = match p.as_bytes() {
        [d, b':', ..] if d.is_ascii_alphabetic() => &p[2..],
        _ => p,
    };
    let p = match p.rfind(is_sep) {
        Some(i) => &p[i + 1..],
        None => p,
    };
    if p.is_empty() { "\\" } else { p }
}

/// Go's `filepath.Dir` on Windows.
fn dir(p: &str) -> String {
    let vol = match p.as_bytes() {
        [d, b':', ..] if d.is_ascii_alphabetic() => &p[..2],
        _ => "",
    };
    match p.rfind(is_sep) {
        Some(i) if i >= vol.len() => paths::clean_lexical(&p[..=i]),
        // shortcut: UNC volumes without a trailing path aren't special-cased;
        // images here are always full paths with a folder.
        _ => format!("{vol}."),
    }
}

fn set(xs: &[&'static str]) -> HashSet<&'static str> {
    xs.iter().copied().collect()
}

// --- Windows rules (Go's rules_windows.go) ---
//
// What severity is judged by on Windows: the programs stealers run as or hide
// in, the folders only administrators can write to, and how Windows writes
// paths and command lines.

/// systemCritical are the Windows processes ABA never suspends or kills:
/// doing so would hang or crash Windows or the desktop.
static SYSTEM_CRITICAL: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    set(&[
        "csrss.exe",
        "lsass.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "smss.exe",
        "svchost.exe",
        "explorer.exe",
        "dwm.exe",
        "msmpeng.exe",
        "fontdrvhost.exe",
        "lsaiso.exe",
        "sihost.exe",
        "ctfmon.exe",
        "audiodg.exe",
    ])
});

/// kernelNames are processes without an executable on disk.
static KERNEL_NAMES: LazyLock<HashSet<&str>> =
    LazyLock::new(|| set(&["system", "registry", "memory compression", "secure system"]));

impl Classifier {
    /// ProtectedProcess reports whether image is one of the Windows processes ABA
    /// must never freeze. The name alone doesn't count: a stealer calling itself
    /// svchost.exe in your Temp folder would otherwise be untouchable. It has to be
    /// the real file, in the folder Windows keeps it in (which only administrators
    /// can write to).
    pub fn protected_process(&self, image: &str) -> bool {
        if !image.contains('\\') {
            return KERNEL_NAMES.contains(image.to_lowercase().as_str());
        }
        let name = base(image).to_lowercase();
        if !SYSTEM_CRITICAL.contains(name.as_str()) {
            return false;
        }
        let d = dir(image);
        match name.as_str() {
            "explorer.exe" => paths::same(&d, &self.env.win_dir),
            "msmpeng.exe" => {
                paths::under(
                    image,
                    &paths::join(&[&self.env.program_data, r"Microsoft\Windows Defender"]),
                ) || paths::under(
                    image,
                    &paths::join(&[&self.env.program_files, "Windows Defender"]),
                )
            }
            _ => paths::same(&d, &paths::join(&[&self.env.win_dir, "System32"])),
        }
    }
}

static LOLBINS: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    set(&[
        "powershell.exe",
        "powershell_ise.exe",
        "pwsh.exe",
        "cmd.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "msbuild.exe",
        "installutil.exe",
        "regasm.exe",
        "regsvcs.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "curl.exe",
        "tar.exe",
        "forfiles.exe",
        "cmstp.exe",
        "wmic.exe",
        "xcopy.exe",
        "robocopy.exe",
        "findstr.exe",
        "msxsl.exe",
        "hh.exe",
        "pcalua.exe",
        "scriptrunner.exe",
        "msdt.exe",
        "esentutl.exe",
        "expand.exe",
        "makecab.exe",
        // Windows tools that copy, print out or upload whatever file they're given:
        // a stealer that never opens a file itself has one of these do it.
        "extrac32.exe",
        "replace.exe",
        "print.exe",
        "diantz.exe",
        "certreq.exe",
        "clip.exe",
        "sort.exe",
        "ftp.exe",
        "scp.exe",
        "sftp.exe",
        "ssh.exe",
        "wsl.exe",
        "bash.exe",
        // Small console tools that loaders hollow out and run inside.
        "more.com",
        "choice.exe",
        "mavinject.exe",
        // .NET Framework tools that stealers (RedLine, AgentTesla, Lumma…) hollow
        // out and run inside, so their reads look like a Microsoft-signed program.
        "applaunch.exe",
        "vbc.exe",
        "csc.exe",
        "jsc.exe",
        "aspnet_compiler.exe",
        "addinprocess.exe",
        "addinprocess32.exe",
        "addinutil.exe",
        "cvtres.exe",
        "caspol.exe",
        "ilasm.exe",
        "ieexec.exe",
    ])
});

/// windowsReaders are the Windows programs with a real reason to open a file
/// in your profile in the background (preview pane). Any other Windows program
/// reading a bait is suspicious: malware hides inside them (injection).
static WINDOWS_READERS: LazyLock<HashSet<&str>> = LazyLock::new(|| set(&["prevhost.exe"]));

static RUNTIMES: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    set(&[
        "python.exe",
        "pythonw.exe",
        "py.exe",
        "pyw.exe",
        "node.exe",
        "java.exe",
        "javaw.exe",
        "ruby.exe",
        "rubyw.exe",
        "perl.exe",
        "php.exe",
        "bun.exe",
        "deno.exe",
        "autoit3.exe",
        "autohotkey.exe",
        "autohotkey64.exe",
        "autohotkeyu64.exe",
        "dotnet.exe",
        "lua.exe",
        "tclsh.exe",
        "wish.exe",
        "autoit3_x64.exe",
        "luajit.exe",
        "electron.exe",
        "nw.exe",
    ])
});

/// dropZones are where downloaded and double-clicked files land. AppData is left
/// out on purpose: tools installed with npm or pip run their scripts from there.
const DROP_ZONES: [(&str, &str); 4] = [
    (r"\desktop\", "Desktop"),
    (r"\downloads\", "Downloads folder"),
    (r"\appdata\local\temp\", "Temp folder"),
    (r"\windows\temp\", "Temp folder"),
];

/// DroppedScript returns the first argument of a runtime's command line that is
/// an absolute path in a drop zone (Desktop, Downloads, Temp), and which zone.
pub fn dropped_script(cmdline: &str) -> (String, String) {
    let args = split_command_line(cmdline);
    for a in args.iter().skip(1) {
        let b = a.as_bytes();
        if b.len() < 3 || !(b[1] == b':' && (b[2] == b'\\' || b[2] == b'/') || a.starts_with(r"\\"))
        {
            continue;
        }
        let p = a.replace('/', "\\").to_lowercase() + "\\";
        for (seg, name) in DROP_ZONES {
            if p.contains(seg) {
                return (a.clone(), name.to_string());
            }
        }
    }
    (String::new(), String::new())
}

/// SplitCommandLine splits a Windows command line into arguments (double quotes
/// group, a backslash before a quote escapes it). Not CommandLineToArgvW: the
/// Go rules, byte for byte.
pub fn split_command_line(s: &str) -> Vec<String> {
    let s = s.as_bytes();
    let mut args = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let (mut in_quote, mut have) = (false, false);
    let mut i = 0;
    while i < s.len() {
        let ch = s[i];
        if ch == b'\\' && i + 1 < s.len() && s[i + 1] == b'"' {
            cur.push(b'"');
            i += 1;
            have = true;
        } else if ch == b'"' {
            in_quote = !in_quote;
            have = true;
        } else if (ch == b' ' || ch == b'\t') && !in_quote {
            if have {
                args.push(String::from_utf8_lossy(&std::mem::take(&mut cur)).into_owned());
                have = false;
            }
        } else {
            cur.push(ch);
            have = true;
        }
        i += 1;
    }
    if have {
        // Only ever split at ASCII bytes, so this is always valid UTF-8.
        args.push(String::from_utf8_lossy(&cur).into_owned());
    }
    args
}

/// Built-in ignores: real-time AV and the search indexer touch everything.
/// Matched on full path (dirs are admin-only), plus a Microsoft signature when known.
const BUILTIN_IGNORE: [&str; 7] = [
    r"%ProgramData%\Microsoft\Windows Defender\Platform\*\MsMpEng.exe",
    r"%ProgramData%\Microsoft\Windows Defender\Platform\*\MpDefenderCoreService.exe",
    r"%ProgramData%\Microsoft\Windows Defender\Platform\*\NisSrv.exe",
    r"%ProgramFiles%\Windows Defender\MsMpEng.exe",
    r"%SystemRoot%\System32\SearchProtocolHost.exe",
    r"%SystemRoot%\System32\SearchIndexer.exe",
    r"%SystemRoot%\System32\SearchFilterHost.exe",
];

/// osVendor reports whether signer is the maker of the operating system.
fn os_vendor(signer: &str) -> bool {
    signer.contains("Microsoft")
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Env {
    pub win_dir: String,
    pub win_temp: String,
    pub program_files: String,
    pub program_files_x86: String,
    pub program_data: String,
}

fn getenv(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}

pub fn default_env() -> Env {
    let mut win = getenv("SystemRoot");
    if win.is_empty() {
        win = r"C:\Windows".into();
    }
    let mut pf = getenv("ProgramW6432");
    if pf.is_empty() {
        pf = getenv("ProgramFiles");
    }
    Env {
        win_temp: paths::join(&[&win, "Temp"]),
        win_dir: win,
        program_files: pf,
        program_files_x86: getenv("ProgramFiles(x86)"),
        program_data: getenv("ProgramData"),
    }
}

impl Env {
    fn expand(&self, p: &str) -> String {
        // shortcut: sequential replace, not Go's one-pass Replacer; differs only if
        // an env value itself contains one of these placeholders.
        p.replace("%ProgramData%", &self.program_data)
            .replace("%ProgramFiles%", &self.program_files)
            .replace("%SystemRoot%", &self.win_dir)
    }

    fn locate(&self, image: &str, pid: u32) -> Location {
        if pid == 4 || image.is_empty() || equal_fold(image, "System") {
            return Location::Kernel;
        }
        if paths::under(image, &self.win_temp) {
            Location::UserWritable
        } else if paths::under(image, &self.win_dir) {
            Location::System
        } else if paths::under(image, &self.program_files)
            || (!self.program_files_x86.is_empty() && paths::under(image, &self.program_files_x86))
            || paths::under(
                image,
                &paths::join(&[&self.program_data, r"Microsoft\Windows Defender\Platform"]),
            )
        {
            Location::ProgramFiles
        } else {
            Location::UserWritable
        }
    }
}

impl Classifier {
    /// byLocation is the verdict for a program that none of the earlier rules
    /// settled: by where it lives and who signed it.
    fn by_location(
        &self,
        image: &str,
        name: &str,
        pid: u32,
        loc: Location,
        sig: Option<&Provenance>,
        sig_note: String,
    ) -> Verdict {
        let valid = sig.is_some_and(|s| s.valid);
        let signer = sig.map(|s| s.signer.as_str()).unwrap_or("");
        match loc {
            Location::System => {
                // Being in the Windows folder proves nothing by itself: a few of its
                // subfolders (Tasks, tracing, spool\drivers\color…) can be written to
                // without admin rights. What Windows ships is signed by Microsoft.
                let microsoft = valid && signer.contains("Microsoft");
                if microsoft
                    && (WINDOWS_READERS.contains(name)
                        || self.user_session.as_ref().is_some_and(|us| !us(pid)))
                {
                    return verdict(TIER_INFO, vec!["Windows component".into(), sig_note]);
                }
                if microsoft {
                    return verdict(
                        TIER_WARN,
                        vec![
                            format!(
                                "{name} (part of Windows) has no reason to read app data: fine if you were copying or opening these files yourself, but malware also hides inside Windows programs"
                            ),
                            sig_note,
                        ],
                    );
                }
                if valid {
                    return verdict(
                        TIER_WARN,
                        vec![
                            "program inside the Windows folder that isn't from Microsoft".into(),
                            sig_note,
                        ],
                    );
                }
                if sig.is_none() {
                    return verdict(
                        TIER_WARN,
                        vec!["program inside the Windows folder".into(), sig_note],
                    );
                }
                verdict(
                    TIER_CRITICAL,
                    vec![
                        format!(
                            "unsigned program inside the Windows folder ({}): everything Windows ships is signed, and parts of that folder can be written to without admin rights",
                            short_dir(image)
                        ),
                        sig_note,
                    ],
                )
            }
            Location::ProgramFiles => {
                if valid {
                    return verdict(
                        TIER_INFO,
                        vec!["installed program (Program Files)".into(), sig_note],
                    );
                }
                verdict(
                    TIER_WARN,
                    vec!["unsigned program in Program Files".into(), sig_note],
                )
            }
            _ => {
                if valid {
                    return verdict(
                        TIER_WARN,
                        vec![
                            "signed program running from a user-writable folder".into(),
                            sig_note,
                        ],
                    );
                }
                verdict(
                    TIER_CRITICAL,
                    vec![
                        format!(
                            "unsigned program running from a user-writable folder ({}): typical of stealers",
                            short_dir(image)
                        ),
                        sig_note,
                    ],
                )
            }
        }
    }
}

static GLOB_CACHE: LazyLock<Mutex<HashMap<String, Regex>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Glob matches a Windows path pattern case-insensitively: '*' within a path
/// segment, '**' across segments, '?' one character.
pub fn glob(pattern: &str, path: &str) -> bool {
    let cached = GLOB_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(pattern)
        .cloned();
    let re = match cached {
        Some(re) => re,
        None => {
            let mut b = String::from("(?i)^");
            let p = pattern.replace('/', "\\");
            let pb = p.as_bytes();
            let mut i = 0;
            while i < pb.len() {
                if pb[i..].starts_with(b"**") {
                    b.push_str(".*");
                    i += 1;
                } else if pb[i] == b'*' {
                    b.push_str(r"[^\\]*");
                } else if pb[i] == b'?' {
                    b.push_str(r"[^\\]");
                } else {
                    // Go quotes string(p[i]): each byte as its own rune (Latin-1),
                    // so a non-ASCII pattern never matches. Kept for parity.
                    b.push_str(&regex::escape(&char::from(pb[i]).to_string()));
                }
                i += 1;
            }
            b.push('$');
            let Ok(re) = Regex::new(&b) else {
                return false; // unreachable: every literal is escaped
            };
            GLOB_CACHE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(pattern.to_string(), re.clone());
            re
        }
    };
    re.is_match(&path.replace('/', "\\"))
}

/// ASCII digits, like Go's `\d` (Rust's `\d` is Unicode).
static VERSION_RUN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[0-9]+(?:[.\-_][0-9]+)+").expect("constant pattern"));

/// GeneralizePath turns version-specific paths into a stable ignore pattern, e.g.
/// ...\Discord\app-1.0.9172\Discord.exe -> ...\Discord\app-*\Discord.exe
pub fn generalize_path(image: &str) -> String {
    let mut segs: Vec<String> = image.split('\\').map(str::to_string).collect();
    let n = segs.len();
    for s in segs.iter_mut().take(n.saturating_sub(1)) {
        // keep the file name exact
        *s = VERSION_RUN.replace_all(s, "*").into_owned();
    }
    segs.join("\\")
}

impl Classifier {
    /// byOrigin lets an operating system judge a reader by more than its own
    /// program, ahead of the rules above. Windows doesn't need to: who
    /// signed the program settles it.
    fn by_origin(
        &self,
        _image: &str,
        _name: &str,
        _pid: u32,
        _sig: Option<&Provenance>,
        _sig_note: &str,
    ) -> Option<Verdict> {
        None
    }

    /// sweepsAllowed reports whether the operating system's rules let this reader
    /// go through many apps' data (besides builtinIgnore and your own rules).
    fn sweeps_allowed(&self, _image: &str, _pid: u32) -> bool {
        false
    }

    /// sameStart lets an operating system add to what a rule pinned to a command
    /// line (or a folder) requires: that it was started the way it was when you
    /// trusted it. Nothing more is asked here.
    fn same_start(&self, _r: &IgnoreRule, _pid: u32) -> bool {
        true
    }
}

/// SweepTrustable reports whether a reader that went through several apps'
/// data may be trusted permanently by its exact command line (a scheduled
/// backup). Not here: see trust.Rule.
pub fn sweep_trustable(_image: &str) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use super::*;

    fn env() -> Env {
        Env {
            win_dir: r"C:\Windows".into(),
            win_temp: r"C:\Windows\Temp".into(),
            program_files: r"C:\Program Files".into(),
            program_files_x86: r"C:\Program Files (x86)".into(),
            program_data: r"C:\ProgramData".into(),
        }
    }

    fn signed(signer: &str) -> Provenance {
        Provenance {
            signed: true,
            valid: true,
            signer: signer.into(),
            ..Default::default()
        }
    }

    fn ms() -> Provenance {
        signed("Microsoft Corporation")
    }
    fn discord() -> Provenance {
        signed("Discord Inc.")
    }
    fn unsigned() -> Provenance {
        Provenance::default()
    }
    fn tampered() -> Provenance {
        Provenance {
            signed: true,
            valid: false,
            error: "bad digest".into(),
            ..Default::default()
        }
    }

    fn discord_bait(dirs: &[&str]) -> Bait {
        Bait {
            id: "discord".into(),
            owner_exes: vec!["discord.exe".into()],
            owner_signer: "Discord".into(),
            owner_dirs: dirs.iter().map(|d| d.to_string()).collect(),
            ..Default::default()
        }
    }

    fn bait_id(id: &str) -> Bait {
        Bait {
            id: id.into(),
            ..Default::default()
        }
    }

    fn rule(path: &str, signer: &str) -> IgnoreRule {
        IgnoreRule {
            path: path.into(),
            signer: signer.into(),
            ..Default::default()
        }
    }

    #[test]
    fn tiers() {
        let c = Classifier {
            env: env(),
            user_session: Some(Box::new(|pid| pid != 200)),
            ..Default::default()
        };
        let dc = discord_bait(&[r"C:\Users\bob\AppData\Local\Discord"]);
        type Case = (
            &'static str,
            &'static str,
            u32,
            Provenance,
            Bait,
            Tier,
            bool,
            bool,
        );
        let cases: Vec<Case> = vec![
            (
                "stealer in temp",
                r"C:\Users\bob\AppData\Local\Temp\x7f3\svchost.exe",
                100,
                unsigned(),
                Bait::default(),
                TIER_CRITICAL,
                false,
                false,
            ),
            (
                "stealer in downloads",
                r"C:\Users\bob\Downloads\FreeRobux.exe",
                100,
                unsigned(),
                Bait::default(),
                TIER_CRITICAL,
                false,
                false,
            ),
            (
                "tampered sig in appdata",
                r"C:\Users\bob\AppData\Roaming\upd.exe",
                100,
                tampered(),
                Bait::default(),
                TIER_CRITICAL,
                false,
                false,
            ),
            (
                "copilot",
                r"C:\Program Files (x86)\Microsoft\Copilot\Application\copilotapp.exe",
                100,
                ms(),
                Bait::default(),
                TIER_INFO,
                false,
                false,
            ),
            (
                "unsigned in program files",
                r"C:\Program Files\Foo\foo.exe",
                100,
                unsigned(),
                Bait::default(),
                TIER_WARN,
                false,
                false,
            ),
            (
                "powershell",
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                100,
                ms(),
                Bait::default(),
                TIER_CRITICAL,
                false,
                false,
            ),
            (
                "notepad (Windows program in your session)",
                r"C:\Windows\System32\notepad.exe",
                100,
                ms(),
                Bait::default(),
                TIER_WARN,
                false,
                false,
            ),
            (
                "explorer",
                r"C:\Windows\explorer.exe",
                100,
                ms(),
                Bait::default(),
                TIER_WARN,
                false,
                false,
            ),
            (
                "preview pane",
                r"C:\Windows\System32\prevhost.exe",
                100,
                ms(),
                Bait::default(),
                TIER_INFO,
                false,
                false,
            ),
            (
                "Windows service (session 0)",
                r"C:\Windows\System32\svchost.exe",
                200,
                ms(),
                Bait::default(),
                TIER_INFO,
                false,
                false,
            ),
            (
                "hollowing target AppLaunch",
                r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\AppLaunch.exe",
                100,
                ms(),
                Bait::default(),
                TIER_CRITICAL,
                false,
                false,
            ),
            (
                "hollowing target vbc",
                r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\vbc.exe",
                100,
                ms(),
                Bait::default(),
                TIER_CRITICAL,
                false,
                false,
            ),
            (
                "signed node in appdata",
                r"C:\Users\bob\AppData\Roaming\nvm\v22\node.exe",
                100,
                signed("OpenJS Foundation"),
                Bait::default(),
                TIER_WARN,
                false,
                false,
            ),
            (
                "unsigned python",
                r"C:\Users\bob\AppData\Local\Temp\_MEI1\python.exe",
                100,
                unsigned(),
                Bait::default(),
                TIER_CRITICAL,
                false,
                false,
            ),
            (
                "signed app in user folder",
                r"C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe",
                100,
                ms(),
                Bait::default(),
                TIER_WARN,
                false,
                false,
            ),
            (
                "smb/kernel",
                "",
                4,
                unsigned(),
                Bait::default(),
                TIER_WARN,
                false,
                false,
            ),
            (
                "defender",
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe",
                100,
                ms(),
                Bait::default(),
                TIER_INFO,
                true,
                false,
            ),
            (
                "fake defender in temp",
                r"C:\Users\bob\AppData\Local\Temp\MsMpEng.exe",
                100,
                unsigned(),
                Bait::default(),
                TIER_CRITICAL,
                false,
                false,
            ),
            (
                "windows temp",
                r"C:\Windows\Temp\a.exe",
                100,
                unsigned(),
                Bait::default(),
                TIER_CRITICAL,
                false,
                false,
            ),
            (
                "real discord owns decoy",
                r"C:\Users\bob\AppData\Local\Discord\app-1.0.9172\Discord.exe",
                100,
                discord(),
                dc.clone(),
                TIER_WARN,
                false,
                true,
            ),
            (
                "genuine discord copied elsewhere doesn't own the decoy",
                r"C:\Users\bob\Downloads\d\Discord.exe",
                100,
                discord(),
                dc.clone(),
                TIER_WARN,
                false,
                false,
            ),
            (
                "unsigned in a writable corner of the Windows folder",
                r"C:\Windows\Tasks\upd.exe",
                100,
                unsigned(),
                Bait::default(),
                TIER_CRITICAL,
                false,
                false,
            ),
            (
                "signed by someone else, inside the Windows folder",
                r"C:\Windows\tracing\tool.exe",
                100,
                discord(),
                Bait::default(),
                TIER_WARN,
                false,
                false,
            ),
            (
                "file-copying Windows tool",
                r"C:\Windows\System32\extrac32.exe",
                100,
                ms(),
                Bait::default(),
                TIER_CRITICAL,
                false,
                false,
            ),
            (
                "upload-capable Windows tool",
                r"C:\Windows\System32\certreq.exe",
                100,
                ms(),
                Bait::default(),
                TIER_CRITICAL,
                false,
                false,
            ),
            (
                "hollowing target more.com",
                r"C:\Windows\System32\more.com",
                100,
                ms(),
                Bait::default(),
                TIER_CRITICAL,
                false,
                false,
            ),
            (
                "fake discord (unsigned) on decoy",
                r"C:\Users\bob\AppData\Local\Discord\Discord.exe",
                100,
                unsigned(),
                discord_bait(&[]),
                TIER_CRITICAL,
                false,
                false,
            ),
        ];
        for (name, image, pid, sig, bait, tier, ign, owner) in cases {
            let v = c.r#final(image, pid, &bait, &sig);
            assert!(
                v.tier == tier && v.ignored == ign && v.decoy_owner == owner,
                "{name}: got {v:?}; want tier={tier} ignored={ign} owner={owner}"
            );
        }
    }

    /// Only the genuine browser, in its own folder, opening a fake profile it
    /// doesn't know is a "host": something running inside it. The same browser
    /// once it took the folder as a profile is the owner; a copy elsewhere, an
    /// unsigned look-alike or any other program is judged the usual way.
    #[test]
    fn host_only_for_the_genuine_browser() {
        let c = Classifier {
            env: env(),
            user_session: Some(Box::new(|_| true)),
            ..Default::default()
        };
        let google = signed("Google LLC");
        let chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
        let per_user = r"C:\Users\bob\AppData\Local\Google\Chrome\Application\chrome.exe";
        let bait = Bait {
            id: "chrome-profile".into(),
            owner_exes: vec!["chrome.exe".into()],
            owner_signer: "Google".into(),
            owner_dirs: vec![
                r"C:\Program Files\Google\Chrome\Application".into(),
                r"C:\Users\bob\AppData\Local\Google\Chrome\Application".into(),
            ],
            unadopted: true,
            ..Default::default()
        };
        for img in [chrome, per_user] {
            let v = c.r#final(img, 1, &bait, &google);
            assert!(
                v.host && !v.decoy_owner && v.tier == TIER_WARN,
                "{img} opening a profile it doesn't know: {v:?}"
            );
            assert!(
                c.owner_candidate(img, &bait),
                "{img} is where the genuine browser lives"
            );
        }
        let mut adopted = bait.clone();
        adopted.unadopted = false;
        let v = c.r#final(chrome, 1, &adopted, &google);
        assert!(!v.host && v.decoy_owner, "the browser's own profile: {v:?}");
        for (name, img, sig) in [
            (
                "a copy elsewhere",
                r"C:\Users\bob\Downloads\c\chrome.exe",
                google.clone(),
            ),
            ("unsigned", chrome, unsigned()),
            (
                "some other program",
                r"C:\Users\bob\AppData\Local\Temp\x\stealer.exe",
                unsigned(),
            ),
            (
                "signed by Microsoft",
                r"C:\Windows\System32\notepad.exe",
                ms(),
            ),
        ] {
            let v = c.r#final(img, 1, &bait, &sig);
            assert!(!v.host && !v.keep_running, "{name}: {v:?}");
        }
        assert!(
            !c.owner_candidate(r"C:\Users\bob\Downloads\c\chrome.exe", &bait)
                && !c.owner_candidate(r"C:\Users\bob\AppData\Local\Temp\x\stealer.exe", &bait),
            "only the browser's own name in its own folder is a candidate"
        );
    }

    #[test]
    fn prelim_assumes_unsigned() {
        let c = Classifier {
            env: env(),
            ..Default::default()
        };
        let v = c.prelim(
            r"C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe",
            1,
            &Bait::default(),
        );
        assert_eq!(
            v.tier, TIER_CRITICAL,
            "prelim for user-folder app should be critical (freeze first, verify after): {v:?}"
        );
        let v = c.prelim(r"C:\Program Files\Foo\foo.exe", 1, &Bait::default());
        assert_eq!(v.tier, TIER_WARN, "prelim program files: {v:?}");
    }

    #[test]
    fn ignore_rules() {
        let c = Classifier {
            env: env(),
            ignore: vec![
                rule(
                    r"C:\Program Files (x86)\Microsoft\Copilot\**\copilotapp.exe",
                    "Microsoft",
                ),
                rule(r"C:\Users\*\AppData\Local\Backblaze\bztransmit*.exe", ""),
            ],
            ..Default::default()
        };
        let copilot = r"C:\Program Files (x86)\Microsoft\Copilot\Application\copilotapp.exe";
        let none = Bait::default();
        assert!(
            c.r#final(copilot, 1, &none, &ms()).ignored,
            "copilot rule should match"
        );
        // Same path but unsigned (e.g. replaced) must not match a signer rule.
        assert!(
            !c.r#final(copilot, 1, &none, &unsigned()).ignored,
            "signer rule matched an unsigned binary"
        );
        // Signer rules can't match before the signature is known.
        assert!(
            !c.prelim(copilot, 1, &none).ignored,
            "signer rule matched in prelim"
        );
        assert!(
            c.prelim(
                r"C:\Users\bob\AppData\Local\Backblaze\bztransmit64.exe",
                1,
                &none
            )
            .ignored,
            "path-only rule should match in prelim"
        );
    }

    #[test]
    fn glob_and_generalize() {
        assert!(
            glob(r"C:\a\*\c.exe", r"c:\A\b\C.EXE")
                && !glob(r"C:\a\*\c.exe", r"C:\a\b\x\c.exe")
                && glob(r"C:\a\**\c.exe", r"C:\a\b\x\c.exe"),
            "glob semantics"
        );
        assert_eq!(
            generalize_path(r"C:\Users\bob\AppData\Local\Discord\app-1.0.9172\Discord.exe"),
            r"C:\Users\bob\AppData\Local\Discord\app-*\Discord.exe"
        );
        assert_eq!(
            generalize_path(
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe"
            ),
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\*\MsMpEng.exe"
        );
    }

    #[test]
    fn trust_rules_are_pinned() {
        let hashes = Arc::new(Mutex::new(HashMap::from([(
            r"C:\Users\bob\Downloads\mytool.exe".to_string(),
            "aaaa".to_string(),
        )])));
        let cmd: HashMap<u32, String> = HashMap::from([
            (1, r#""C:\Python312\python.exe" C:\me\sync.py"#.to_string()),
            (
                2,
                r#""C:\Python312\python.exe" C:\Temp\grab.py"#.to_string(),
            ),
        ]);
        let h = hashes.clone();
        let c = Classifier {
            env: env(),
            hash: Some(Box::new(move |img| {
                h.lock().unwrap().get(img).cloned().unwrap_or_default()
            })),
            command_line: Some(Box::new(move |pid| {
                cmd.get(&pid).cloned().unwrap_or_default()
            })),
            ignore: vec![
                IgnoreRule {
                    baits: vec!["aws".into()],
                    ..rule(r"C:\Users\*\AppData\Roaming\npm\**\opencode.exe", "Anomaly")
                },
                IgnoreRule {
                    sha256: "aaaa".into(),
                    baits: vec!["discord".into()],
                    ..rule(r"C:\Users\bob\Downloads\mytool.exe", "")
                },
                IgnoreRule {
                    command_line: r#""C:\Python312\python.exe" C:\me\sync.py"#.into(),
                    baits: vec!["aws".into()],
                    ..rule(r"C:\Python312\python.exe", "Python Software Foundation")
                },
            ],
            ..Default::default()
        };
        let oc = r"C:\Users\bob\AppData\Roaming\npm\node_modules\opencode-ai\bin\opencode.exe";
        let anomaly = signed("Anomaly Innovations, Inc.");
        let v = c.r#final(oc, 5, &bait_id("aws"), &anomaly);
        assert!(v.ignored && v.by_rule, "trusted app on its bait: {v:?}");
        // The same trusted app going after another bait (injected code?) is not covered.
        let v = c.r#final(oc, 5, &bait_id("discord"), &anomaly);
        assert!(!v.ignored, "trust leaked to another bait: {v:?}");
        // Unsigned trust is pinned to the file's hash: a different file at the same path isn't trusted.
        let tool = r"C:\Users\bob\Downloads\mytool.exe";
        let v = c.r#final(tool, 5, &bait_id("discord"), &unsigned());
        assert!(v.ignored, "pinned unsigned tool: {v:?}");
        hashes.lock().unwrap().insert(tool.into(), "bbbb".into());
        let v = c.r#final(tool, 5, &bait_id("discord"), &unsigned());
        assert!(!v.ignored, "replaced file still trusted: {v:?}");
        // Runtimes are pinned to one command line.
        let psf = signed("Python Software Foundation");
        let v = c.r#final(r"C:\Python312\python.exe", 1, &bait_id("aws"), &psf);
        assert!(v.ignored, "trusted script: {v:?}");
        let v = c.r#final(r"C:\Python312\python.exe", 2, &bait_id("aws"), &psf);
        assert!(
            !v.ignored,
            "another script trusted through python.exe: {v:?}"
        );
    }

    #[test]
    fn runtime_running_a_dropped_script() {
        let java = r"C:\Program Files\Eclipse Adoptium\jre-21.0.13.9-hotspot\bin\javaw.exe";
        let cmd: HashMap<u32, String> = HashMap::from([
            (1, format!(r#""{java}" -jar "C:\Users\bob\Desktop\zombiesurvival.jar""#)),
            (2, r#""C:\Python312\pythonw.exe" C:\Users\bob\Downloads\free_nitro.pyw"#.into()),
            (3, r#"node "C:\Users\bob\AppData\Local\Temp\x1\run.js" --silent"#.into()),
            (5, format!(r#""{java}" -jar C:\Users\bob\OneDrive\Desktop\mod.jar"#)), // pid 4 is the kernel
            (10, r#""C:\Python312\python.exe" C:\Users\bob\code\sync.py"#.into()),
            (11, r"node C:\Users\bob\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js".into()),
            (12, r#""C:\Python312\python.exe" -c "print(1)""#.into()),
            (13, r#""C:\Python312\python.exe" sync.py --out C:\Users\bob\Downloads"#.into()),
        ]);
        let cmd1 = cmd[&1].clone();
        let probe = cmd.clone();
        let c = Classifier {
            env: env(),
            command_line: Some(Box::new(move |pid| {
                probe.get(&pid).cloned().unwrap_or_default()
            })),
            ..Default::default()
        };
        let sig = signed("Eclipse.org Foundation, Inc.");
        let d = bait_id("discord");
        for (pid, img) in [
            (1, java),
            (2, r"C:\Python312\pythonw.exe"),
            (3, r"C:\Program Files\nodejs\node.exe"),
            (5, java),
        ] {
            let v = c.r#final(img, pid, &d, &sig);
            assert_eq!(
                v.tier, TIER_CRITICAL,
                "pid {pid} ({}): a script from a drop zone must be critical, got {v:?}",
                cmd[&pid]
            );
        }
        // Scripts kept elsewhere (your projects, npm/pip tools in AppData) stay a warning.
        for (pid, img) in [
            (10, r"C:\Python312\python.exe"),
            (11, r"C:\Program Files\nodejs\node.exe"),
            (12, r"C:\Python312\python.exe"),
        ] {
            let v = c.r#final(img, pid, &d, &sig);
            assert_eq!(
                v.tier, TIER_WARN,
                "pid {pid} ({}): want warn, got {v:?}",
                cmd[&pid]
            );
        }
        // A drop-zone path anywhere on the command line counts: we can't tell a
        // script from an argument, and reading a bait is enough to be wrong here.
        let v = c.r#final(r"C:\Python312\python.exe", 13, &d, &sig);
        assert_eq!(v.tier, TIER_CRITICAL, "drop-zone argument: {v:?}");
        assert_eq!(
            dropped_script(&cmd1),
            (
                r"C:\Users\bob\Desktop\zombiesurvival.jar".to_string(),
                "Desktop".to_string()
            )
        );
    }

    #[test]
    fn split_command_line_cases() {
        let got = split_command_line(
            r#""C:\Program Files\x\a.exe" -jar "C:\a b\c.jar"  plain "q\"uote""#,
        );
        let want = [
            r"C:\Program Files\x\a.exe",
            "-jar",
            r"C:\a b\c.jar",
            "plain",
            r#"q"uote"#,
        ];
        assert_eq!(got, want);
    }

    #[test]
    fn sweep_exempt() {
        let c = Classifier {
            env: env(),
            ignore: vec![
                rule(r"C:\Program Files\Backblaze\bztransmit64.exe", "Backblaze"),
                IgnoreRule {
                    baits: vec!["aws".into()],
                    ..rule(r"C:\Program Files\Foo\foo.exe", "Foo")
                },
            ],
            ..Default::default()
        };
        let bb = signed("Backblaze, Inc.");
        assert!(
            c.sweep_exempt(r"C:\Program Files\Backblaze\bztransmit64.exe", 1, Some(&bb)),
            "all-bait rule should allow sweeps"
        );
        let foo = signed("Foo Ltd");
        assert!(
            !c.sweep_exempt(r"C:\Program Files\Foo\foo.exe", 1, Some(&foo)),
            "single-bait trust must not allow sweeps"
        );
        assert!(
            c.sweep_exempt(
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1-0\MsMpEng.exe",
                1,
                Some(&ms())
            ),
            "defender"
        );
        assert!(
            !c.sweep_exempt(r"C:\Windows\explorer.exe", 1, Some(&ms())),
            "explorer must not be sweep-exempt"
        );
    }

    /// Protected processes are recognised by the real file, never by the name.
    #[test]
    fn protected_process_goes_by_the_real_file() {
        let c = Classifier {
            env: env(),
            ..Default::default()
        };
        for img in [
            r"C:\Windows\System32\svchost.exe",
            r"C:\Windows\explorer.exe",
            r"c:\windows\system32\LSASS.EXE",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe",
            "System",
            "Registry",
            "Memory Compression",
        ] {
            assert!(c.protected_process(img), "{img} should be protected");
        }
        for img in [
            r"C:\Users\bob\AppData\Local\Temp\svchost.exe",
            r"C:\Users\bob\Downloads\explorer.exe",
            r"C:\Windows\Tasks\svchost.exe",
            r"C:\Windows\Temp\csrss.exe",
            r"C:\Windows\System32\explorer.exe",
            r"C:\Users\bob\MsMpEng.exe",
            r"C:\Windows\System32\notepad.exe",
            r"C:\Windows\System32\conhost.exe",
            "",
        ] {
            assert!(!c.protected_process(img), "{img} must not be protected");
        }
    }

    /// A Windows program is only looked at once its signature is known: before
    /// that it isn't frozen on spec (it usually is what it says).
    #[test]
    fn windows_folder_before_the_signature_is_known() {
        let c = Classifier {
            env: env(),
            ..Default::default()
        };
        let notepad = r"C:\Windows\System32\notepad.exe";
        let v = c.prelim(notepad, 1, &Bait::default());
        assert_eq!(v.tier, TIER_WARN, "prelim: {v:?}");
        let v = c.r#final(notepad, 1, &Bait::default(), &unsigned());
        assert_eq!(
            v.tier, TIER_CRITICAL,
            "an unsigned file where notepad should be: {v:?}"
        );
    }

    // Not in Go: the hand-ported filepath.Base / filepath.Dir and the Verdict JSON contract.
    #[test]
    fn base_and_dir_match_go() {
        for (p, b, d) in [
            (r"C:\Windows\explorer.exe", "explorer.exe", r"C:\Windows"),
            (r"C:\x.exe", "x.exe", r"C:\"),
            (r"C:\a\b\", "b", r"C:\a\b"),
            ("C:/a/b.exe", "b.exe", r"C:\a"),
            ("foo", "foo", "."),
            ("", ".", "."),
        ] {
            assert_eq!(base(p), b, "base({p})");
            assert_eq!(dir(p), d, "dir({p})");
        }
    }

    #[test]
    fn verdict_json() {
        let v = Verdict {
            tier: TIER_WARN,
            reasons: vec!["a<b".into()],
            host: true,
            ..Default::default()
        };
        assert_eq!(
            crate::gojson::marshal(&v).unwrap(),
            r#"{"tier":"warn","reasons":["a\u003cb"],"host":true}"#
        );
        let back: Verdict =
            serde_json::from_str(r#"{"tier":"info","reasons":null,"swept":null}"#).unwrap();
        assert_eq!(back.tier, TIER_INFO);
        assert!(back.reasons.is_empty() && back.swept.is_empty());
    }
}
