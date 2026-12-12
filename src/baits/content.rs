//! Believable fake content for the bait files.
//!
//! Everything random here comes from the system's cryptographic generator
//! (Go: `crypto/rand`), so no output is reproducible: only its shape is the
//! same as the Go version's.

use std::collections::BTreeMap;

use chrono::{DateTime, Local, TimeDelta};
use windows::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};

/// Gen produces believable fake content. A single persona is shared by all
/// baits so they corroborate each other (same name in passwords.txt, the fake
/// browser profile, FileZilla…). None of it relates to the real user.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Gen {
    pub first: String,
    pub last: String,
    pub email: String,
    pub user: String,
    pub year: i64,
    /// kind -> data (aws_keys: id/secret/region, web: url)
    pub canary: BTreeMap<String, BTreeMap<String, String>>,
}

const FIRST_NAMES: &[&str] = &[
    "Jordan", "Taylor", "Casey", "Morgan", "Riley", "Avery", "Jamie", "Quinn", "Reese", "Alex",
    "Drew", "Skyler", "Cameron", "Logan", "Parker",
];
const LAST_NAMES: &[&str] = &[
    "Marsh",
    "Holloway",
    "Brennan",
    "Whitaker",
    "Calloway",
    "Prescott",
    "Lindqvist",
    "Okafor",
    "Delgado",
    "Ashford",
    "Kowalski",
    "Navarro",
    "Fairbanks",
    "Thornton",
];
const DOMAINS: &[&str] = &[
    "outlook.com",
    "gmail.com",
    "proton.me",
    "yahoo.com",
    "hotmail.com",
];
const PW_WORDS: &[&str] = &[
    "Summer",
    "Brightwater",
    "Falcon",
    "Maple",
    "Riverside",
    "Copper",
    "Winter",
    "Harbor",
    "Lucky",
    "Thunder",
    "Velvet",
    "Orchid",
    "Granite",
    "Sunset",
];
/// A slice of the BIP-39 English list.
const SEED_WORDS: &str = "abandon ability able about absorb abstract absurd access accident account accuse acid acoustic
		across action actor actual adapt address adjust admit adult advance advice afford again agent agree ahead aim air
		alarm album alert alien allow almost alone alpha already also alter always amazing among amount amused anchor ancient
		angle animal ankle announce annual answer antenna antique anxiety apart apology appear apple approve april arch arctic
		arena argue armor army arrange arrest arrive arrow artist artwork aspect assault asset assist assume athlete atom
		attack attend auction audit august aunt author auto autumn average avocado avoid awake aware away awesome awful
		bacon badge balance bamboo banana banner barely bargain barrel basket battle beach bean beauty become beef before
		begin behave believe below bench benefit best betray better beyond bicycle bird birth bitter black blade blame
		blanket blast bleak bless blind blood blossom blue blur blush board boat body boil bomb bone bonus book boost border
		boring borrow boss bottom bounce brain brand brass brave bread breeze brick bridge brief bright bring brisk broccoli
		broken bronze broom brother brown brush bubble buddy budget buffalo build bulb bulk bullet bundle bunker burden
		burger burst butter buyer buzz cabbage cabin cable cactus cage cake call calm camera camp canal cancel candy cannon
		canoe canvas canyon capable capital captain carbon card cargo carpet carry cart case cash casino castle casual
		catalog catch category cattle caught cause caution cave ceiling celery cement census century cereal certain chair
		chalk champion change chaos chapter charge chase cheap check cheese chef cherry chest chicken chief child chimney";

/// Cryptographically random bytes.
pub(crate) fn rand_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    if n > 0 {
        // SAFETY: the buffer is valid for its length; no algorithm handle is needed
        // with BCRYPT_USE_SYSTEM_PREFERRED_RNG.
        let st = unsafe { BCryptGenRandom(None, &mut b, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
        assert!(st.is_ok(), "BCryptGenRandom: {st:?}");
    }
    b
}

/// A uniform random number in [0, n) (Go: `rand.Int`). n must be positive.
pub(crate) fn rint(n: i64) -> i64 {
    assert!(n > 0, "rint({n})");
    let n = n as u64;
    let zone = u64::MAX - u64::MAX % n;
    loop {
        let v = u64::from_le_bytes(rand_bytes(8).try_into().unwrap());
        if v < zone {
            return (v % n) as i64;
        }
    }
}

fn pick<'a>(xs: &[&'a str]) -> &'a str {
    xs[rint(xs.len() as i64) as usize]
}

pub(crate) fn rand_alnum(n: usize, alphabet: &str) -> String {
    let a = alphabet.as_bytes();
    (0..n)
        .map(|_| a[rint(a.len() as i64) as usize] as char)
        .collect()
}

const UPPER_DIGITS: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const ALNUM: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64(data: &[u8], alphabet: &[u8], pad: bool) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            out.push(alphabet[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
        if pad {
            for _ in c.len()..3 {
                out.push('=');
            }
        }
    }
    out
}

/// `base64.StdEncoding`.
pub(crate) fn b64_std(data: &[u8]) -> String {
    b64(data, B64, true)
}

/// `base64.RawStdEncoding`.
fn b64_raw_std(data: &[u8]) -> String {
    b64(data, B64, false)
}

/// `base64.RawURLEncoding`.
pub(crate) fn b64_raw_url(data: &[u8]) -> String {
    b64(data, B64_URL, false)
}

impl Gen {
    /// NewGen creates a random persona.
    pub fn new() -> Gen {
        let first = pick(FIRST_NAMES).to_string();
        let last = pick(LAST_NAMES).to_string();
        let year = 1980 + rint(20);
        let user = format!(
            "{}{}",
            format!("{}{}", &first[..1], last).to_lowercase(),
            year % 100
        );
        let email = format!(
            "{}{}@{}",
            format!("{first}.{last}").to_lowercase(),
            year,
            pick(DOMAINS)
        );
        Gen {
            first,
            last,
            email,
            user,
            year,
            canary: BTreeMap::new(),
        }
    }

    fn password(&self) -> String {
        let syms = "!#$%&*";
        match rint(3) {
            0 => format!(
                "{}{}{}",
                pick(PW_WORDS),
                2015 + rint(10),
                rand_alnum(1, syms)
            ),
            1 => format!(
                "{}-{}-{}",
                rand_alnum(4, ALNUM),
                rand_alnum(4, ALNUM),
                rand_alnum(4, ALNUM)
            ),
            _ => format!("{}#{}{}", pick(PW_WORDS), pick(PW_WORDS), rint(100)),
        }
    }

    fn seed(&self, n: usize) -> Vec<&'static str> {
        let words: Vec<&'static str> = SEED_WORDS.split_whitespace().collect();
        (0..n).map(|_| pick(&words)).collect()
    }

    fn canary(&self, kind: &str, key: &str) -> String {
        self.canary
            .get(kind)
            .and_then(|m| m.get(key))
            .cloned()
            .unwrap_or_default()
    }

    /// Persona serialises the fake identity so repairs recreate consistent content.
    pub fn persona(&self) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("first".into(), self.first.clone()),
            ("last".into(), self.last.clone()),
            ("email".into(), self.email.clone()),
            ("user".into(), self.user.clone()),
            ("year".into(), self.year.to_string()),
        ])
    }
}

/// GenFromPersona restores a Gen (falls back to a fresh persona).
pub fn gen_from_persona(p: &BTreeMap<String, String>) -> Gen {
    let mut g = Gen::new();
    let get = |k: &str| p.get(k).cloned().unwrap_or_default();
    if get("first").is_empty() {
        return g;
    }
    (g.first, g.last, g.email, g.user) = (get("first"), get("last"), get("email"), get("user"));
    if let Ok(y) = get("year").trim().parse() {
        g.year = y;
    }
    g
}

/// genGitCredentials is git's plain-text credential store: one URL per line,
/// with the user name and password (here, tokens) in it.
pub(crate) fn gen_git_credentials(g: &Gen) -> Vec<u8> {
    let host = format!("{}-consulting", g.last.to_lowercase());
    format!(
        "https://{}:glpat-{}@gitlab.{host}.internal\nhttps://deploy:{}@git.{host}.internal\n",
        g.user,
        rand_alnum(20, ALNUM),
        rand_alnum(40, "0123456789abcdef")
    )
    .into_bytes()
}

pub(crate) fn gen_passwords_txt(g: &Gen) -> Vec<u8> {
    let mut b = String::from("# keep this private!!\n\n");
    let rows = [
        ("email", g.email.clone()),
        ("bank", g.user.clone()),
        ("amazon", g.email.clone()),
        ("paypal", g.email.clone()),
        ("router admin", "admin".to_string()),
        (
            "work vpn",
            format!("{}{}", &g.first[..1], g.last).to_lowercase(),
        ),
        ("steam", format!("{}_gg", g.user)),
    ];
    for (k, v) in rows {
        b.push_str(&format!("{k:<14} {v:<36} / {}\n", g.password()));
    }
    let url = g.canary("web", "url");
    if !url.is_empty() {
        b.push_str(&format!("\npassword manager backup: {url}\n"));
    }
    b.push_str("\ncrypto wallet seed is in the other file\n");
    b.replace('\n', "\r\n").into_bytes()
}

pub(crate) fn gen_seed_txt(g: &Gen) -> Vec<u8> {
    let w = g.seed(12);
    format!(
        "MetaMask recovery phrase - DO NOT LOSE\r\n\r\n{}\r\n{}\r\n{}\r\n\r\nwallet address: 0x{}\r\n",
        w[..4].join(" "),
        w[4..8].join(" "),
        w[8..].join(" "),
        hex(&rand_bytes(20))
    )
    .into_bytes()
}

pub(crate) fn gen_backup_codes(g: &Gen) -> Vec<u8> {
    let mut b = format!("BACKUP VERIFICATION CODES\r\n{}\r\n\r\n", g.email);
    for i in 0..10 {
        b.push_str(&format!(
            "{}. {:04} {:04}\r\n",
            i + 1,
            rint(10000),
            rint(10000)
        ));
    }
    b.push_str("\r\n(Each code can be used once)\r\n");
    b.into_bytes()
}

pub(crate) fn gen_kdbx(_: &Gen) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0x9AA2D903u32.to_le_bytes()); // KeePass signature 1
    b.extend_from_slice(&0xB54BFB67u32.to_le_bytes()); // KDBX signature 2
    b.extend_from_slice(&0x00040001u32.to_le_bytes()); // version 4.1
    b.extend(rand_bytes(3000 + rint(4000) as usize));
    b
}

pub(crate) fn gen_local_state(g: &Gen) -> Vec<u8> {
    let mut k = b"DPAPI".to_vec();
    k.extend(rand_bytes(226));
    format!(
        r#"{{"browser":{{"enabled_labs_experiments":[],"last_redirect_origin":""}},"os_crypt":{{"audit_enabled":true,"encrypted_key":"{}"}},"profile":{{"info_cache":{{"Default":{{"active_time":{}.0,"name":"{}","user_name":"{}"}}}},"last_used":"Default"}}}}"#,
        b64_std(&k),
        (Local::now() - TimeDelta::hours(48)).timestamp(),
        g.first,
        g.email
    )
    .into_bytes()
}

pub(crate) fn gen_preferences(g: &Gen) -> Vec<u8> {
    format!(
        r#"{{"account_info":[{{"email":"{}","full_name":"{} {}"}}],"profile":{{"name":"{}"}}}}"#,
        g.email, g.first, g.last, g.first
    )
    .into_bytes()
}

/// leveldb log record framing is irrelevant to a tripwire; what matters is that
/// the files exist where stealers look and contain the strings they grep for.
pub(crate) fn gen_metamask_log(_: &Gen) -> Vec<u8> {
    let vault = format!(
        r#"{{"data":"{}","iv":"{}","keyMetadata":{{"algorithm":"PBKDF2","params":{{"iterations":600000}}}},"salt":"{}"}}"#,
        b64_std(&rand_bytes(420)),
        b64_std(&rand_bytes(16)),
        b64_std(&rand_bytes(32))
    );
    let mut b = rand_bytes(7);
    b.extend_from_slice(
        format!(
            r#"{{"KeyringController":{{"vault":"{}"}},"MetaMetricsController":{{"participateInMetaMetrics":false}}}}"#,
            vault.replace('"', r#"\""#)
        )
        .as_bytes(),
    );
    b.extend(rand_bytes(64));
    b
}

pub(crate) fn gen_level_db_manifest(_: &Gen) -> Vec<u8> {
    let mut b = vec![0x56, 0x8a, 0x2e, 0x1b, 0x1c, 0x00, 0x01, 0x01, 0x1a];
    b.extend_from_slice(b"leveldb.BytewiseComparator");
    b
}

pub(crate) fn gen_atomic_log(_: &Gen) -> Vec<u8> {
    let mut b = rand_bytes(7);
    b.extend_from_slice(
        format!(
            "_file://\x00\x01general_mnemonic\x01\"{}\"",
            b64_std(&rand_bytes(180))
        )
        .as_bytes(),
    );
    b.extend(rand_bytes(32));
    b
}

pub(crate) fn gen_seco(_: &Gen) -> Vec<u8> {
    let mut b = b"SECO\x00\x00\x00\x00".to_vec();
    b.extend(rand_bytes(900 + rint(600) as usize));
    b
}

pub(crate) fn gen_exodus_passphrase(_: &Gen) -> Vec<u8> {
    format!(r#"{{"passphrase":"{}"}}"#, hex(&rand_bytes(32))).into_bytes()
}

const BASE58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

pub(crate) fn gen_electrum_wallet(g: &Gen) -> Vec<u8> {
    let xprv = format!("xprv9s21ZrQH143K{}", rand_alnum(95, BASE58));
    let xpub = format!("xpub661MyMwAqRbc{}", rand_alnum(95, BASE58));
    format!(
        r#"{{"addr_history":{{}},"keystore":{{"seed":"{}","type":"bip32","xprv":"{xprv}","xpub":"{xpub}"}},"seed_type":"segwit","seed_version":18,"use_encryption":false,"wallet_type":"standard"}}"#,
        g.seed(12).join(" ")
    )
    .into_bytes()
}

pub(crate) fn gen_tdf(_: &Gen) -> Vec<u8> {
    let mut b = b"TDF$\x8a\x5c\x3f\x00".to_vec();
    b.extend(rand_bytes(300 + rint(500) as usize));
    b
}

pub(crate) fn gen_discord_ldb(_: &Gen) -> Vec<u8> {
    let id = b64_raw_std(
        (100000000000000000 + rint(899999999999999999))
            .to_string()
            .as_bytes(),
    );
    let token = format!(
        "{id}.{}.{}",
        rand_alnum(6, ALNUM),
        rand_alnum(38, &format!("{ALNUM}-_"))
    );
    let mut b = rand_bytes(40);
    b.extend_from_slice(format!("_https://discord.com\x00\x01token\x01\"{token}\"").as_bytes());
    b.extend(rand_bytes(120));
    b
}

pub(crate) fn gen_site_manager(g: &Gen) -> Vec<u8> {
    let pw = b64_std(g.password().as_bytes());
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<FileZilla3 version=\"3.67.1\" platform=\"windows\">
\t<Servers>
\t\t<Server>
\t\t\t<Host>ftp.{}-studio.net</Host>
\t\t\t<Port>21</Port>
\t\t\t<Protocol>0</Protocol>
\t\t\t<Type>0</Type>
\t\t\t<User>{}</User>
\t\t\t<Pass encoding=\"base64\">{pw}</Pass>
\t\t\t<Logontype>1</Logontype>
\t\t\t<Name>website</Name>
\t\t</Server>
\t</Servers>
</FileZilla3>
",
        g.last.to_lowercase(),
        g.user
    )
    .into_bytes()
}

pub(crate) fn gen_recent_servers(g: &Gen) -> Vec<u8> {
    let pw = b64_std(g.password().as_bytes());
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<FileZilla3 version=\"3.67.1\" platform=\"windows\">
\t<RecentServers>
\t\t<Server>
\t\t\t<Host>{}.{}.{}.{}</Host>
\t\t\t<Port>22</Port>
\t\t\t<Protocol>1</Protocol>
\t\t\t<User>root</User>
\t\t\t<Pass encoding=\"base64\">{pw}</Pass>
\t\t</Server>
\t</RecentServers>
</FileZilla3>
",
        45 + rint(100),
        rint(255),
        rint(255),
        1 + rint(250)
    )
    .into_bytes()
}

pub(crate) fn gen_aws_credentials(g: &Gen) -> Vec<u8> {
    let (mut id, mut secret) = (
        format!("AKIA{}", rand_alnum(16, UPPER_DIGITS)),
        rand_alnum(40, &format!("{ALNUM}+/")),
    );
    if !g.canary("aws_keys", "id").is_empty() {
        (id, secret) = (g.canary("aws_keys", "id"), g.canary("aws_keys", "secret"));
    }
    format!("[default]\r\naws_access_key_id = {id}\r\naws_secret_access_key = {secret}\r\n")
        .into_bytes()
}

pub(crate) fn gen_aws_config(g: &Gen) -> Vec<u8> {
    let mut region = g.canary("aws_keys", "region");
    if region.is_empty() {
        region = "us-east-1".into();
    }
    format!("[default]\r\nregion = {region}\r\noutput = json\r\n").into_bytes()
}

pub(crate) fn gen_ssh_key(_: &Gen) -> Vec<u8> {
    let mut raw = b"openssh-key-v1\x00".to_vec();
    raw.extend(rand_bytes(1650));
    let mut body = b64_std(&raw).as_str().to_owned();
    let mut b = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    while body.len() > 70 {
        b.push_str(&body[..70]);
        b.push('\n');
        body = body[70..].to_string();
    }
    b.push_str(&body);
    b.push_str("\n-----END OPENSSH PRIVATE KEY-----\n");
    b.into_bytes()
}

pub(crate) fn gen_profiles_ini(profile: &str) -> Vec<u8> {
    format!(
        "[Profile0]\r\nName=default-release\r\nIsRelative=1\r\nPath=Profiles/{profile}\r\nDefault=1\r\n\r\n[General]\r\nStartWithLastProfile=1\r\nVersion=2\r\n"
    )
    .into_bytes()
}

pub(crate) fn gen_firefox_logins(_: &Gen) -> Vec<u8> {
    let enc = || {
        let mut b = vec![0x30, 0x7a, 0x04, 0x10];
        b.extend(rand_bytes(118));
        b64_std(&b)
    };
    format!(
        r#"{{"nextId":3,"logins":[{{"id":1,"hostname":"https://accounts.google.com","encryptedUsername":"{}","encryptedPassword":"{}","encType":1,"timesUsed":14}},{{"id":2,"hostname":"https://www.paypal.com","encryptedUsername":"{}","encryptedPassword":"{}","encType":1,"timesUsed":3}}],"version":3}}"#,
        enc(),
        enc(),
        enc(),
        enc()
    )
    .into_bytes()
}

/// A time up to maxDays ago (at least a minute ago).
pub(crate) fn past(max_days: i64) -> DateTime<Local> {
    Local::now() - TimeDelta::minutes(1 + rint(max_days * 24 * 60))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_go() {
        // Values from Go's encoding/base64.
        assert_eq!(b64_std(b""), "");
        assert_eq!(b64_std(b"f"), "Zg==");
        assert_eq!(b64_std(b"fo"), "Zm8=");
        assert_eq!(b64_std(b"foo"), "Zm9v");
        assert_eq!(b64_std(&[0xfb, 0xff]), "+/8=");
        assert_eq!(b64_raw_std(b"fo"), "Zm8");
        assert_eq!(b64_raw_url(&[0xfb, 0xff]), "-_8");
        for n in [1, 2, 7, 1000] {
            assert!(rint(n) < n);
        }
    }
}
