//! The lists NetShield can block with (Go: the package's `Categories` and the
//! HaGeZi sources), the names it never blocks, and the TLDs it never forwards.
//! All of it is taken from the 0.12.3 binary's data.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

const HOME: &str = "https://github.com/hagezi/dns-blocklists";
const LICENSE: &str = "GPL-3.0";
const RAW: &str = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/";
const CDN: &str = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/";
const SUFFIX: &str = "-onlydomains.txt";

/// One downloadable block list (Go: `netshield.Source`).
#[derive(Clone, Debug, PartialEq)]
pub struct Source {
    /// "hagezi-tif": also the list's file name (lists\<id>.bin).
    pub id: String,
    pub name: String,
    /// Tried in order: GitHub, then jsDelivr.
    pub urls: Vec<String>,
    pub home: String,
    pub license: String,
    /// A real copy has at least this many names ([`super::sane`]).
    pub min_entries: i64,
    /// … and at most this many.
    pub max_entries: i64,
}

/// A kind of site the user switches on or off (Go: `netshield.Category`).
#[derive(Clone, Debug, PartialEq)]
pub struct Category {
    pub id: &'static str,
    pub label: &'static str,
    pub says: &'static str,
    pub caveat: &'static str,
    pub warn: &'static str,
    /// On unless the user chose otherwise.
    pub recommended: bool,
    // guess: the second bool at +0x51 (1 for malware and ads, like the first);
    // its name and use aren't known.
    pub default_on: bool,
    pub sources: Vec<Source>,
}

fn source(file: &str, name: &str, min: i64, max: i64) -> Source {
    Source {
        id: format!("hagezi-{file}"),
        name: format!("HaGeZi {name}"),
        urls: vec![
            format!("{RAW}{file}{SUFFIX}"),
            format!("{CDN}{file}{SUFFIX}"),
        ],
        home: HOME.into(),
        license: LICENSE.into(),
        min_entries: min,
        max_entries: max,
    }
}

/// Every category, in the window's order.
pub fn categories() -> &'static [Category] {
    static C: OnceLock<Vec<Category>> = OnceLock::new();
    C.get_or_init(|| {
        let cat = |id, label, says, caveat, warn, rec: bool, sources| Category {
            id,
            label,
            says,
            caveat,
            warn,
            recommended: rec,
            default_on: rec,
            sources,
        };
        vec![
            cat(
                "malware",
                "Malware, phishing & scams",
                "Sites that spread malware, steal logins, or run scams and fake shops. Adds to Defender's SmartScreen: it also covers programs that aren't browsers.",
                "",
                "",
                true,
                vec![
                    source("tif", "Threat Intelligence Feeds", 100_000, 4_000_000),
                    source("fake", "Fake", 1_000, 200_000),
                ],
            ),
            cat(
                "ads",
                "Ads & trackers",
                "Ad servers, pop-ups, trackers and analytics, in browsers and in apps.",
                "A site that won't work without its ads may break: unblock it with one click.",
                "",
                true,
                vec![
                    source("multi", "Multi NORMAL", 50_000, 1_500_000),
                    source("popupads", "Pop-Up Ads", 5_000, 600_000),
                ],
            ),
            cat(
                "telemetry",
                "Device telemetry",
                "What Windows, Office, Apple and smart TVs report about you to their makers.",
                "Some Microsoft and Apple features that rely on it may stop working.",
                "",
                false,
                vec![
                    source("native.winoffice", "Microsoft Tracker", 50, 20_000),
                    source("native.apple", "Apple Tracker", 10, 10_000),
                    source("native.amazon", "Amazon Tracker", 10, 10_000),
                    source("native.samsung", "Samsung Tracker", 10, 10_000),
                    source("native.lgwebos", "LG webOS Tracker", 10, 10_000),
                ],
            ),
            cat(
                "adult",
                "Adult content (NSFW)",
                "Pornography and other adult sites.",
                "",
                "",
                false,
                vec![source("nsfw", "NSFW", 20_000, 2_000_000)],
            ),
            cat(
                "gambling",
                "Gambling",
                "Betting, casino and lottery sites.",
                "",
                "",
                false,
                vec![source("gambling", "Gambling", 50_000, 4_000_000)],
            ),
            cat(
                "social",
                "Social media",
                "Facebook, Instagram, TikTok, X, Snapchat and other social networks.",
                "Blocks their apps too. A server your phone alerts use stays open.",
                "",
                false,
                vec![source("social", "Social Networks", 1_000, 100_000)],
            ),
            cat(
                "piracy",
                "Piracy",
                "Pirated software, film and music sites, where cracked programs often carry malware.",
                "",
                "",
                false,
                vec![source("anti.piracy", "Anti-Piracy", 5_000, 600_000)],
            ),
            cat(
                "bypass",
                "DNS bypass (encrypted DNS, VPNs, proxies)",
                "Services that let browsers and apps skip NetShield: public encrypted DNS, free VPNs and proxies, Tor.",
                "Can stop your own VPN app from connecting or signing in (it blocks VPN providers' sites), and iCloud Private Relay. Use a VPN? Leave this off, or unblock your VPN's site in Lately blocked.",
                "can stop VPN apps",
                false,
                vec![source(
                    "doh-vpn-proxy-bypass",
                    "Encrypted DNS/VPN/Tor/Proxy Bypass",
                    2_000,
                    200_000,
                )],
            ),
        ]
    })
}

/// The category with this ID.
pub fn category_by_id(id: &str) -> Option<&'static Category> {
    categories().iter().find(|c| c.id == id)
}

/// The category a list (source) belongs to.
pub fn category_of_source(source_id: &str) -> Option<&'static Category> {
    categories()
        .iter()
        .find(|c| c.sources.iter().any(|s| s.id == source_id))
}

/// Every source, category by category.
pub fn sources() -> Vec<&'static Source> {
    categories().iter().flat_map(|c| c.sources.iter()).collect()
}

/// Names no list may block, with what they are (Go: map.init.0). A list that
/// has one is refused ([`super::list::parse_list`]); the resolver never blocks
/// on its own: see [`PROTECTED_HOSTS`].
pub const PROTECTED: &[(&str, &str)] = &[
    ("microsoft.com", "Microsoft"),
    ("windows.com", "Windows"),
    ("windowsupdate.com", "Windows Update"),
    ("update.microsoft.com", "Windows Update"),
    ("windowsupdate.microsoft.com", "Windows Update"),
    ("live.com", "Microsoft accounts"),
    ("microsoftonline.com", "Microsoft sign-in"),
    ("msftconnecttest.com", "Windows' internet check"),
    ("msftncsi.com", "Windows' internet check"),
    ("apple.com", "Apple"),
    ("icloud.com", "iCloud"),
    ("mesu.apple.com", "Apple software update"),
    ("swscan.apple.com", "Apple software update"),
    ("google.com", "Google"),
    ("gstatic.com", "Google"),
    ("abetterantivirus.com", "ABA's website"),
    ("update.abetterantivirus.com", "ABA's updates"),
    ("github.com", "GitHub"),
    ("githubusercontent.com", "GitHub"),
    ("objects.githubusercontent.com", "GitHub"),
    ("release-assets.githubusercontent.com", "GitHub"),
    ("raw.githubusercontent.com", "GitHub (these lists)"),
    ("jsdelivr.net", "jsDelivr (these lists)"),
    ("cdn.jsdelivr.net", "jsDelivr (these lists)"),
    ("ntfy.sh", "phone alerts"),
    ("cloudflare.com", "Cloudflare"),
    ("akamaihd.net", "Akamai"),
    ("cloudfront.net", "Amazon CloudFront"),
    ("amazonaws.com", "Amazon Web Services"),
    ("azureedge.net", "Azure"),
    ("digicert.com", "certificate checks"),
    ("letsencrypt.org", "certificate checks"),
    ("ubuntu.com", "Ubuntu updates"),
    ("debian.org", "Debian updates"),
    ("fedoraproject.org", "Fedora updates"),
];

pub fn protected_map() -> &'static HashMap<&'static str, &'static str> {
    static M: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    M.get_or_init(|| PROTECTED.iter().copied().collect())
}

/// TLDs that are never on the internet (Go: map.init.1): never blocked,
/// answered by the PC's own DNS servers.
pub fn local_tlds() -> &'static HashSet<&'static str> {
    static S: OnceLock<HashSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| {
        [
            "local",
            "arpa",
            "localhost",
            "lan",
            "home",
            "internal",
            "test",
            "invalid",
            "example",
            "onion",
            "localdomain",
            "corp",
        ]
        .into_iter()
        .collect()
    })
}

/// Hosts the resolver never blocks, nor anything under them (Go:
/// `protectedHosts`): updates, sign-ins, certificate and time checks,
/// connectivity checks, these lists, ABA itself.
pub const PROTECTED_HOSTS: &[&str] = &[
    "windowsupdate.com",
    "update.microsoft.com",
    "windowsupdate.microsoft.com",
    "delivery.mp.microsoft.com",
    "dl.delivery.mp.microsoft.com",
    "download.microsoft.com",
    "sls.microsoft.com",
    "licensing.mp.microsoft.com",
    "displaycatalog.mp.microsoft.com",
    "login.live.com",
    "login.microsoftonline.com",
    "crl.microsoft.com",
    "ocsp.msocsp.com",
    "go.microsoft.com",
    "fe2.update.microsoft.com",
    "wd.microsoft.com",
    "wdcp.microsoft.com",
    "wdcpalt.microsoft.com",
    "definitionupdates.microsoft.com",
    "smartscreen.microsoft.com",
    "smartscreen-prod.microsoft.com",
    "checkappexec.microsoft.com",
    "urs.microsoft.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "captive.apple.com",
    "connectivitycheck.gstatic.com",
    "clients3.google.com",
    "detectportal.firefox.com",
    "nmcheck.gnome.org",
    "network-test.debian.org",
    "connectivity-check.ubuntu.com",
    "swscan.apple.com",
    "swdist.apple.com",
    "swcdn.apple.com",
    "mesu.apple.com",
    "gdmf.apple.com",
    "updates.cdn-apple.com",
    "albert.apple.com",
    "gs.apple.com",
    "ocsp.apple.com",
    "ocsp2.apple.com",
    "valid.apple.com",
    "crl.apple.com",
    "osrecovery.apple.com",
    "oscdn.apple.com",
    "appldnld.apple.com",
    "digicert.com",
    "letsencrypt.org",
    "lencr.org",
    "sectigo.com",
    "globalsign.com",
    "time.windows.com",
    "time.apple.com",
    "time.euro.apple.com",
    "pool.ntp.org",
    "ntp.ubuntu.com",
    "time.cloudflare.com",
    "time.google.com",
    "time.nist.gov",
    "dsp.mp.microsoft.com",
    "do.dsp.mp.microsoft.com",
    "archive.ubuntu.com",
    "security.ubuntu.com",
    "ports.ubuntu.com",
    "ppa.launchpadcontent.net",
    "deb.debian.org",
    "security.debian.org",
    "dl.fedoraproject.org",
    "mirrors.fedoraproject.org",
    "download.fedoraproject.org",
    "mirror.centos.org",
    "snapcraft.io",
    "snapcraftcontent.com",
    "flathub.org",
    "dl.flathub.org",
    "abetterantivirus.com",
    "update.abetterantivirus.com",
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "raw.githubusercontent.com",
    "cdn.jsdelivr.net",
    "ntfy.sh",
    "canarytokens.org",
    "canarytokens.com",
];
