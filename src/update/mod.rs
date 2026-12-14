//! Package update finds, verifies and installs new ABA releases.
//!
//! Trust chain: a release's SHA256SUMS.txt must carry a valid ed25519
//! signature (SHA256SUMS.txt.sig) from the release key whose public half is
//! compiled into this binary. Only then is the exe's SHA-256 checked against
//! the signed list. A compromised download host, a swapped release asset or a
//! TLS-intercepting proxy can't get code installed without the private key.
//!
//! Go takes a `context.Context`; here the network calls take a
//! `cancel: &AtomicBool`, checked before each request and while reading a
//! body. A cancelled call returns the error "context canceled" (Go's
//! `ctx.Err()`). Each request also has Go's 5-minute client timeout, cut to
//! what is left of a `httpx::with_deadline` flag.

use std::fs;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{gofs, minertrap};

mod apply;
pub use apply::{apply, cleanup, dir};

#[cfg(test)]
mod download_test;
#[cfg(test)]
mod installps1_windows_test;
#[cfg(test)]
mod update_test;

pub const REPO: &str = "vulnix0x4/a-better-antivirus";
const USER_AGENT: &str = "aba-updater";
const MAX_EXE: u64 = 200 << 20;
const MAX_SMALL: u64 = 1 << 20;

/// PublicKey verifies release signatures (base64 ed25519). The private half
/// signs SHA256SUMS.txt in the release workflow.
pub const PUBLIC_KEY: &str = "VLEZ7MWwcu4LFSYPzA71J9M0WWbqQryOGki0GSvuihU=";

/// ReleasesAPI is where GitHub lists the releases, and API the newest
/// published one.
pub const RELEASES_API: &str = "https://api.github.com/repos/vulnix0x4/a-better-antivirus/releases";
pub const API: &str = "https://api.github.com/repos/vulnix0x4/a-better-antivirus/releases/latest";

/// TrustedHosts are where release metadata and assets may come from. GitHub
/// redirects asset downloads to its CDN; the http client follows redirects,
/// and the signature check is what actually decides trust.
pub const TRUSTED_HOSTS: &[&str] = &["api.github.com", "github.com"];

/// sumsName is the signed checksum list of the files for this system.
const SUMS_NAME: &str = "SHA256SUMS.txt";

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Asset {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "browser_download_url")]
    pub url: String,
    #[serde(rename = "size")]
    pub size: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Release {
    #[serde(rename = "tag_name")]
    pub tag: String,
    #[serde(rename = "draft")]
    pub draft: bool,
    #[serde(rename = "prerelease")]
    pub prerelease: bool,
    #[serde(rename = "html_url")]
    pub html_url: String,
    #[serde(rename = "assets", deserialize_with = "crate::gojson::null_default")]
    pub assets: Vec<Asset>,
}

impl Release {
    fn asset(&self, name: &str) -> Option<&Asset> {
        self.assets.iter().find(|a| a.name == name)
    }
}

/// Where releases come from: GitHub and the built-in key, or a test's own
/// (Go's tests overwrite `PublicKey`, `ReleasesAPI`, `TrustedHosts` and `client`).
struct Source {
    public_key: String,
    releases_api: String,
    trusted_hosts: Vec<String>,
    agent: ureq::Agent,
}

impl Source {
    fn github() -> anyhow::Result<Source> {
        let Some((repo, key)) = channel() else {
            bail!(NO_CHANNEL);
        };
        Self::from_channel(repo, key)
    }

    fn from_channel(repo: &str, key: &str) -> anyhow::Result<Source> {
        Ok(Source {
            public_key: key.into(),
            releases_api: format!("https://api.github.com/repos/{repo}/releases"),
            trusted_hosts: TRUSTED_HOSTS.iter().map(|h| h.to_string()).collect(),
            agent: crate::httpx::agent(Duration::from_secs(5 * 60))?,
        })
    }
}

/// AssetName is the release file for this PC's operating system and
/// architecture: aba_v1.2.3_windows_amd64.exe.
pub fn asset_name(tag: &str) -> String {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        a => a,
    };
    format!("aba_{tag}_windows_{arch}.exe")
}

/// Latest asks GitHub for the newest published release.
pub fn latest(cancel: &AtomicBool) -> anyhow::Result<Release> {
    latest_from(&Source::github()?, cancel)
}

fn latest_from(src: &Source, cancel: &AtomicBool) -> anyhow::Result<Release> {
    let b = get(
        src,
        cancel,
        &format!("{}/latest", src.releases_api),
        MAX_SMALL,
    )
    .context("check for updates")?;
    let r: Release = serde_json::from_slice(&b).context("check for updates")?;
    if r.tag.is_empty() {
        bail!("check for updates: no release found");
    }
    Ok(r)
}

/// Newer reports whether release tag is newer than the running version.
/// Dev/CI builds and anything that isn't plain vX.Y.Z never update.
pub fn newer(current: &str, tag: &str) -> bool {
    match (parse(current), parse(tag)) {
        (Some(c), Some(t)) => t > c,
        _ => false,
    }
}

/// Updatable reports whether this build can update itself at all: a
/// release version with a release channel of its own (see `channel`).
pub fn updatable(current: &str) -> bool {
    channel().is_some() && parse(current).is_some()
}

/// Why a build of the port doesn't update itself.
pub const NO_CHANNEL: &str = "this build has no release channel of its own, so it doesn't update itself (build it with ABA_UPDATE_REPO=owner/name and ABA_UPDATE_KEY=<base64 ed25519 public key>)";

/// The port's own release channel, set when building. Port-only (not in Go):
/// without both values, or with upstream's repo or key, nothing is checked or
/// downloaded, so the Rust build is never replaced by upstream's Go binary.
fn channel() -> Option<(&'static str, &'static str)> {
    channel_from(
        option_env!("ABA_UPDATE_REPO"),
        option_env!("ABA_UPDATE_KEY"),
    )
}

fn channel_from(
    repo: Option<&'static str>,
    key: Option<&'static str>,
) -> Option<(&'static str, &'static str)> {
    let (repo, key) = (repo?.trim(), key?.trim());
    if repo.is_empty() || key.is_empty() || repo.eq_ignore_ascii_case(REPO) || key == PUBLIC_KEY {
        return None;
    }
    Some((repo, key))
}

fn parse(v: &str) -> Option<[i64; 3]> {
    let v = v.trim();
    let v = v.strip_prefix('v').unwrap_or(v);
    let parts: Vec<&str> = v.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let mut out = [0; 3];
    for (i, p) in parts.iter().enumerate() {
        // Go's strconv.Atoi: an optional sign, decimal digits, int64 range.
        out[i] = p.parse::<i64>().ok().filter(|n| *n >= 0)?;
    }
    Some(out)
}

/// Download fetches the release exe for this PC into dir, after verifying the
/// signed checksum list. It returns the path of the verified file. The
/// release's list of mining pools (minertrap::POOLS_FILE_NAME), where this
/// system's checksum list has one, comes with it, as checked as the exe, to
/// pools_beside(the exe's path): apply installs the two together.
pub fn download(cancel: &AtomicBool, r: &Release, dir: &str) -> anyhow::Result<String> {
    download_from(&Source::github()?, cancel, r, dir)
}

fn download_from(
    src: &Source,
    cancel: &AtomicBool,
    r: &Release,
    dir: &str,
) -> anyhow::Result<String> {
    if r.draft || r.prerelease {
        bail!("refusing a draft or pre-release");
    }
    let name = asset_name(&r.tag);
    if r.asset(&name).is_none() {
        bail!("release {} has no {name}", r.tag);
    }
    let sums = signed_sums(src, cancel, r)?;
    let body = fetch_listed(src, cancel, r, &sums, &name, MAX_EXE)?;
    let mut pools = None;
    if lookup(&sums, minertrap::POOLS_FILE_NAME).is_ok() {
        // a release with the list
        pools = Some(fetch_listed(
            src,
            cancel,
            r,
            &sums,
            minertrap::POOLS_FILE_NAME,
            MAX_SMALL,
        )?);
    }
    fs::create_dir_all(dir)?;
    let out = gofs::j(&[dir, &format!("aba-{}.exe", r.tag)]);
    write_file(&out, &body)?;
    let _ = fs::remove_file(pools_beside(&out));
    if let Some(p) = pools {
        write_file(&pools_beside(&out), &p)?;
    }
    Ok(out)
}

/// PoolsBeside is where download puts the list of mining pools that goes with
/// the downloaded exe.
pub fn pools_beside(exe: &str) -> String {
    format!("{}.pools.txt", exe.strip_suffix(".exe").unwrap_or(exe))
}

/// Pools fetches the list of mining pools of release tag (the one this
/// program came with), checked against the release's signed checksum list. It
/// is how an install that doesn't have the file gets it: one updated by a
/// version that had the list built in, or set up from the bare exe.
pub fn pools(cancel: &AtomicBool, tag: &str) -> anyhow::Result<Vec<u8>> {
    pools_from(&Source::github()?, cancel, tag)
}

fn pools_from(src: &Source, cancel: &AtomicBool, tag: &str) -> anyhow::Result<Vec<u8>> {
    if parse(tag).is_none() {
        bail!("{tag} is not a published version");
    }
    let url = format!("{}/tags/{}", src.releases_api, path_escape(tag));
    let b = get(src, cancel, &url, MAX_SMALL)?;
    let r: Release = serde_json::from_slice(&b)?;
    if r.tag != tag || r.draft || r.prerelease {
        bail!("no published release {tag}");
    }
    let sums = signed_sums(src, cancel, &r)?;
    fetch_listed(
        src,
        cancel,
        &r,
        &sums,
        minertrap::POOLS_FILE_NAME,
        MAX_SMALL,
    )
}

/// Go's `url.PathEscape`.
fn path_escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~$&+:=@".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// signedSums fetches the release's checksum list for this system, and
/// returns it only if its signature is the release key's.
fn signed_sums(src: &Source, cancel: &AtomicBool, r: &Release) -> anyhow::Result<Vec<u8>> {
    let sig_name = format!("{SUMS_NAME}.sig");
    let (Some(sums_a), Some(sig_a)) = (r.asset(SUMS_NAME), r.asset(&sig_name)) else {
        bail!("release {} is not signed (no {sig_name})", r.tag);
    };
    let sums = get(src, cancel, &sums_a.url, MAX_SMALL)?;
    let sig = get(src, cancel, &sig_a.url, MAX_SMALL)?;
    verify_with(&src.public_key, &sums, &sig)?;
    Ok(sums)
}

/// fetchListed downloads one of the release's files and returns it only if
/// its hash is the one in the signed list.
fn fetch_listed(
    src: &Source,
    cancel: &AtomicBool,
    r: &Release,
    sums: &[u8],
    name: &str,
    limit: u64,
) -> anyhow::Result<Vec<u8>> {
    let want = lookup(sums, name)?;
    let Some(a) = r.asset(name) else {
        bail!("release {} has no {name}", r.tag);
    };
    let body = get(src, cancel, &a.url, limit)?;
    let got: String = Sha256::digest(&body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if !got.eq_ignore_ascii_case(&want) {
        bail!("{name}: checksum mismatch, not installing");
    }
    Ok(body)
}

/// writeFile writes b to path all at once: a reader sees the old file or the
/// new one, never half of it.
fn write_file(path: &str, b: &[u8]) -> anyhow::Result<()> {
    let tmp = format!("{path}.part");
    fs::write(&tmp, b)?;
    let _ = fs::remove_file(path);
    fs::rename(&tmp, path)?;
    Ok(())
}

/// VerifySignature checks sig (base64 ed25519, optional trailing newline) over msg.
pub fn verify_signature(msg: &[u8], sig: &[u8]) -> anyhow::Result<()> {
    let Some((_, key)) = channel() else {
        bail!(NO_CHANNEL);
    };
    verify_with(key, msg, sig)
}

/// Go's `base64.StdEncoding.DecodeString`: padded, `\r` and `\n` skipped,
/// non-zero trailing bits allowed.
fn b64_decode(s: &str) -> Option<Vec<u8>> {
    use base64::engine::{GeneralPurpose, GeneralPurposeConfig};
    const STD: GeneralPurpose = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    );
    let s: String = s.chars().filter(|c| *c != '\r' && *c != '\n').collect();
    STD.decode(s).ok()
}

fn verify_with(key: &str, msg: &[u8], sig: &[u8]) -> anyhow::Result<()> {
    let Some(public) = b64_decode(key).filter(|k| k.len() == 32) else {
        bail!("bad built-in release key");
    };
    let Some(raw) = b64_decode(String::from_utf8_lossy(sig).trim()).filter(|s| s.len() == 64)
    else {
        bail!("release signature is malformed");
    };
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &public)
        .verify(msg, &raw)
        .map_err(|_| anyhow!("release signature is INVALID: not installing"))
}

/// lookup finds name's hash in a sha256sum-style list ("<hex>  <name>").
fn lookup(sums: &[u8], name: &str) -> anyhow::Result<String> {
    for line in String::from_utf8_lossy(sums).split('\n') {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() == 2 && f[1].strip_prefix('*').unwrap_or(f[1]) == name && f[0].len() == 64 {
            return Ok(f[0].to_lowercase());
        }
    }
    bail!("{name} is not in the signed checksum list")
}

fn get(src: &Source, cancel: &AtomicBool, raw_url: &str, limit: u64) -> anyhow::Result<Vec<u8>> {
    let mut req = src.agent.get(raw_url);
    // A stalled request ends with the caller's deadline, not 5 min later.
    if let Some(left) = crate::httpx::remaining(cancel) {
        req = req.timeout(left.min(Duration::from_secs(5 * 60)));
    }
    let trusted = req.request_url().ok().and_then(|u| {
        let u = u.as_url();
        let mut host = u.host_str()?.to_lowercase();
        if let Some(p) = u.port() {
            host = format!("{host}:{p}");
        }
        (u.scheme() == "https" && src.trusted_hosts.contains(&host)).then(|| u.path().to_string())
    });
    let Some(path) = trusted else {
        bail!("refusing to download from {raw_url:?}");
    };
    if cancel.load(Ordering::Relaxed) {
        bail!("context canceled");
    }
    let resp = match req
        .set("User-Agent", USER_AGENT)
        .set(
            "Accept",
            "application/vnd.github+json, application/octet-stream",
        )
        .call()
    {
        Ok(r) => r,
        Err(ureq::Error::Status(code, _)) => bail!("{path}: HTTP {code}"),
        Err(e) => return Err(e.into()),
    };
    if resp.status() != 200 {
        bail!("{path}: HTTP {}", resp.status());
    }
    let mut body = resp.into_reader().take(limit + 1);
    let mut b = Vec::new();
    let mut buf = [0u8; 64 << 10];
    loop {
        if cancel.load(Ordering::Relaxed) {
            bail!("context canceled");
        }
        match body.read(&mut buf)? {
            0 => break,
            n => b.extend_from_slice(&buf[..n]),
        }
    }
    if b.len() as u64 > limit {
        bail!("{path}: response too large");
    }
    Ok(b)
}

/// Manifest describes a release: its version, channel and the block lists
/// shipped with it (Go: `update.Manifest`; its readers are in the closed
/// part of 0.12.3 and not ported yet).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Manifest {
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "schema")]
    pub schema: i64,
    #[serde(rename = "channel")]
    pub channel: String,
    #[serde(rename = "version")]
    pub version: String,
    #[serde(rename = "published", with = "crate::gojson::gotime")]
    pub published: Option<chrono::DateTime<chrono::Local>>,
    #[serde(rename = "notes", skip_serializing_if = "String::is_empty")]
    pub notes: String,
    /// List name to its file. shortcut: empty is written `{}` where a nil Go map is `null`.
    // guess: map value type (string) not read from the Go struct.
    #[serde(rename = "lists", deserialize_with = "crate::gojson::null_default")]
    pub lists: std::collections::BTreeMap<String, String>,
}
